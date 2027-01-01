<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;
use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Pluggable 3-tier human verification engine:
 *  1) passive   - HMAC form timestamp + hidden honeypot + optional same-origin hint
 *  2) pow       - ALTCHA v1 protocol-compatible local SHA-256 Proof-of-Work with DB atomic anti-replay
 *  3) turnstile - Cloudflare Turnstile strict 3-state siteverify (pass / fail / unavailable)
 */
final class ChallengeService
{
    public const POW_FIELD = 'altcha';
    public const TS_FIELD = 'sk_ts';
    public const HP_FIELD = 'sk_hp_site';
    public const TURNSTILE_FIELD = 'cf-turnstile-response';
    private const TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

    /**
     * Generates a signed passive timestamp token bound to scope.
     */
    public static function createPassiveToken(string $scope, ?int $now = null, ?Options $options = null): string
    {
        $ts = $now ?? time();
        $key = Support::deriveKey('passive_' . $scope, $options);
        if ($key === '') {
            return '';
        }
        $sig = hash_hmac('sha256', $scope . '|' . $ts, $key);

        return $ts . '.' . substr($sig, 0, 32);
    }

    /**
     * Evaluates passive signals without hard-blocking innocent privacy browsers.
     *
     * @param array<array-key, mixed> $post
     * @param array<string, mixed>|null $server
     * @return array{riskScore: int, reasons: array<int, string>}
     */
    public static function evaluatePassive(
        array $post,
        string $scope,
        int $minSeconds = 2,
        ?int $now = null,
        ?Options $options = null,
        ?array $server = null
    ): array {
        $tsNow = $now ?? time();
        $score = 0;
        $reasons = [];

        $hp = isset($post[self::HP_FIELD]) && is_scalar($post[self::HP_FIELD])
            ? Support::trim((string) $post[self::HP_FIELD])
            : '';
        if ($hp !== '') {
            $score += 60;
            $reasons[] = 'honeypot_filled';
        }

        $token = isset($post[self::TS_FIELD]) && is_string($post[self::TS_FIELD])
            ? Support::trim($post[self::TS_FIELD])
            : '';
        if ($token === '') {
            $score += 15;
            $reasons[] = 'missing_ts_token';
        } else {
            $parts = explode('.', $token, 2);
            $candidates = Support::deriveKeyCandidates('passive_' . $scope, $options);
            if (count($parts) === 2 && ctype_digit($parts[0]) && count($candidates) > 0) {
                $issued = (int) $parts[0];
                $sigOk = false;
                foreach ($candidates as $cand) {
                    $expected = substr(hash_hmac('sha256', $scope . '|' . $issued, $cand['key']), 0, 32);
                    if (hash_equals($expected, $parts[1])) {
                        $sigOk = true;
                        break;
                    }
                }
                if (!$sigOk) {
                    $score += 35;
                    $reasons[] = 'invalid_ts_sig';
                } elseif (($tsNow - $issued) < $minSeconds) {
                    $score += 40;
                    $reasons[] = 'submitted_too_fast';
                } elseif (($tsNow - $issued) > (86400 * 8)) {
                    $score += 10;
                    $reasons[] = 'stale_ts_token';
                }
            } else {
                $score += 20;
                $reasons[] = 'malformed_ts_token';
            }
        }

        $srv = $server ?? $_SERVER;
        $siteUrl = Support::trustedSiteUrl($options);
        $referer = isset($srv['HTTP_REFERER']) && is_string($srv['HTTP_REFERER']) ? $srv['HTTP_REFERER'] : '';
        if ($siteUrl !== '' && $referer !== '') {
            $siteHost = strtolower((string) parse_url($siteUrl, PHP_URL_HOST));
            $refHost = strtolower((string) parse_url($referer, PHP_URL_HOST));
            if ($siteHost !== '' && $refHost !== '' && $siteHost !== $refHost) {
                $score += 30;
                $reasons[] = 'cross_origin_referer';
            }
        }

        return ['riskScore' => $score, 'reasons' => $reasons];
    }

    /**
     * Issues an ALTCHA v1 protocol-compatible SHA-256 Proof-of-Work challenge.
     * Trailing '&' in salt prevents boundary collisions during hash($salt . $number).
     *
     * @return array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string}
     */
    public static function issuePowChallenge(
        string $scope,
        int $maxNumber = 35000,
        int $ttlSeconds = 300,
        ?int $now = null,
        ?Options $options = null,
        ?int $fixedSecretNumber = null
    ): array {
        $safeScope = in_array($scope, ['login', 'comment', 'search'], true) ? $scope : 'comment';
        $safeMax = max(1000, min(500000, $maxNumber));
        $expires = ($now ?? time()) + max(60, min(900, $ttlSeconds));
        $nonce = Support::randomHex(16);
        $salt = $nonce . '?expires=' . $expires . '&scope=' . $safeScope . '&max=' . $safeMax . '&';
        $secretNumber = $fixedSecretNumber !== null
            ? max(0, min($safeMax, $fixedSecretNumber))
            : random_int(1000, $safeMax);

        $challenge = hash('sha256', $salt . (string) $secretNumber);
        $scopedKey = self::derivePowKey($expires, $safeScope, $safeMax, $options);
        $signature = hash_hmac('sha256', $challenge, $scopedKey);

        return [
            'algorithm' => 'SHA-256',
            'challenge' => $challenge,
            'maxnumber' => $safeMax,
            'salt' => $salt,
            'signature' => $signature
        ];
    }

    /**
     * Verifies an ALTCHA v1 payload in O(1) time and atomically consumes it via DB primary key.
     *
     * @return array{ok: bool, code: string, message: string}
     */
    public static function verifyPowPayload(
        string $payloadB64,
        string $expectedScope,
        ?Db $db = null,
        ?int $now = null,
        ?Options $options = null
    ): array {
        $safeScope = in_array($expectedScope, ['login', 'comment', 'search'], true) ? $expectedScope : 'comment';
        $cleanB64 = Support::trim($payloadB64);
        if ($cleanB64 === '') {
            return ['ok' => false, 'code' => 'missing', 'message' => '缺少人机验证凭据，请等待本地校验完成后重试。'];
        }
        if (strlen($cleanB64) > 2732) {
            return ['ok' => false, 'code' => 'too_large', 'message' => '验证载荷超出允许长度。'];
        }
        $decodedRaw = base64_decode($cleanB64, true);
        if (!is_string($decodedRaw) || $decodedRaw === '' || strlen($decodedRaw) > 2048) {
            return ['ok' => false, 'code' => 'invalid_base64', 'message' => '验证载荷格式无效。'];
        }
        $data = json_decode($decodedRaw, true);
        if (!is_array($data)) {
            return ['ok' => false, 'code' => 'invalid_json', 'message' => '验证载荷解析失败。'];
        }

        $algorithm = isset($data['algorithm']) && is_string($data['algorithm']) ? $data['algorithm'] : '';
        $challenge = isset($data['challenge']) && is_string($data['challenge']) ? strtolower($data['challenge']) : '';
        $salt = isset($data['salt']) && is_string($data['salt']) ? $data['salt'] : '';
        $signature = isset($data['signature']) && is_string($data['signature']) ? strtolower($data['signature']) : '';
        $numberRaw = $data['number'] ?? null;

        if (
            $algorithm !== 'SHA-256'
            || preg_match('/^[a-f0-9]{64}$/', $challenge) !== 1
            || preg_match('/^[a-f0-9]{64}$/', $signature) !== 1
        ) {
            return ['ok' => false, 'code' => 'invalid_fields', 'message' => '验证参数不合法。'];
        }
        if (!is_int($numberRaw) && !(is_string($numberRaw) && ctype_digit($numberRaw))) {
            return ['ok' => false, 'code' => 'invalid_number', 'message' => '验证解值格式无效。'];
        }
        $number = (int) $numberRaw;
        if ($number < 0 || !Support::endsWith($salt, '&')) {
            return ['ok' => false, 'code' => 'invalid_salt', 'message' => '验证盐值格式无效。'];
        }

        $qPos = strpos($salt, '?');
        if ($qPos === false) {
            return ['ok' => false, 'code' => 'missing_salt_params', 'message' => '验证参数缺失。'];
        }
        $saltParams = [];
        parse_str(rtrim(substr($salt, $qPos + 1), '&'), $saltParams);
        $expiresRaw = isset($saltParams['expires']) && is_string($saltParams['expires']) ? $saltParams['expires'] : '';
        $scope = isset($saltParams['scope']) && is_string($saltParams['scope']) ? $saltParams['scope'] : '';
        $maxRaw = isset($saltParams['max']) && is_string($saltParams['max']) ? $saltParams['max'] : '';

        if (!ctype_digit($expiresRaw) || !ctype_digit($maxRaw)) {
            return ['ok' => false, 'code' => 'bad_salt_meta', 'message' => '验证元数据格式错误。'];
        }
        $expires = (int) $expiresRaw;
        $maxNumber = (int) $maxRaw;
        $tsNow = $now ?? time();

        if ($scope !== $safeScope) {
            return ['ok' => false, 'code' => 'scope_mismatch', 'message' => '验证作用域不匹配，请刷新页面重试。'];
        }
        if ($expires < $tsNow) {
            return ['ok' => false, 'code' => 'expired', 'message' => '验证已过期，请刷新后重试。'];
        }
        if ($maxNumber < 1 || $maxNumber > 500000 || $number > $maxNumber) {
            return ['ok' => false, 'code' => 'number_out_of_range', 'message' => '验证解值超出范围。'];
        }

        $scopedKey = self::derivePowKey($expires, $scope, $maxNumber, $options);
        if ($scopedKey === '') {
            return ['ok' => false, 'code' => 'key_unavailable', 'message' => '服务端验证密钥不可用。'];
        }
        $expectedSig = hash_hmac('sha256', $challenge, $scopedKey);
        if (!hash_equals($expectedSig, $signature)) {
            return ['ok' => false, 'code' => 'bad_signature', 'message' => '验证签名无效。'];
        }

        $computed = hash('sha256', $salt . (string) $number);
        if (!hash_equals($computed, $challenge)) {
            return ['ok' => false, 'code' => 'bad_solution', 'message' => '工作量证明校验未通过。'];
        }

        // Atomic single-use replay prevention via primary-key insert into securitykit_states.
        $replayKey = 'pow:' . hash('sha256', $challenge . '|' . $salt);
        try {
            $dbInstance = $db ?? Db::get();
            $dbInstance->query($dbInstance
                ->insert('table.securitykit_states')
                ->rows([
                    'state_key' => $replayKey,
                    'category' => 'pow',
                    'owner_uid' => 0,
                    'step_counter' => 1,
                    'payload' => $safeScope,
                    'expires_at' => $expires + 60,
                    'created_at' => $tsNow
                ]));
        } catch (\Throwable $e) {
            return ['ok' => false, 'code' => 'replayed', 'message' => '该验证凭据已被使用，请刷新后重试。'];
        }

        return ['ok' => true, 'code' => 'ok', 'message' => '验证通过。'];
    }

    /**
     * Strict 3-state Cloudflare Turnstile verification.
     * Missing or invalid token ALWAYS returns 'fail'; only network/5xx errors return 'unavailable'.
     *
     * @param callable|null $httpPoster Optional injectable transport for tests returning array{ok:bool, status:int, body:string}.
     * @return array{state: string, code: string, message: string}
     */
    public static function verifyTurnstile(
        string $token,
        string $secretKey,
        string $remoteIp,
        string $expectedHost = '',
        ?callable $httpPoster = null
    ): array {
        $cleanToken = Support::trim($token);
        if ($cleanToken === '') {
            return [
                'state' => 'fail',
                'code' => 'missing_token',
                'message' => '请先完成 Cloudflare Turnstile 人机验证。'
            ];
        }
        if (strlen($cleanToken) > 2048) {
            return ['state' => 'fail', 'code' => 'token_too_long', 'message' => 'Turnstile 令牌长度异常。'];
        }
        $cleanSecret = Support::trim($secretKey);
        if ($cleanSecret === '') {
            return ['state' => 'unavailable', 'code' => 'missing_secret', 'message' => '未配置 Turnstile Secret Key。'];
        }

        $postFields = http_build_query([
            'secret' => $cleanSecret,
            'response' => $cleanToken,
            'remoteip' => $remoteIp
        ]);

        if ($httpPoster !== null) {
            $resp = $httpPoster(self::TURNSTILE_VERIFY_URL, $postFields);
        } else {
            $resp = self::postTurnstileHttps($postFields);
        }

        if (
            !is_array($resp)
            || ($resp['ok'] ?? false) !== true
            || (int) ($resp['status'] ?? 0) >= 500
            || (int) ($resp['status'] ?? 0) === 0
        ) {
            return ['state' => 'unavailable', 'code' => 'network_error', 'message' => 'Turnstile 验证服务暂不可达。'];
        }

        $body = is_string($resp['body'] ?? null) ? $resp['body'] : '';
        $json = json_decode($body, true);
        if (!is_array($json)) {
            return ['state' => 'unavailable', 'code' => 'bad_response', 'message' => 'Turnstile 响应异常。'];
        }

        if (($json['success'] ?? false) !== true) {
            return ['state' => 'fail', 'code' => 'rejected', 'message' => 'Cloudflare Turnstile 验证未通过，请重试。'];
        }

        if ($expectedHost !== '') {
            $respHost = isset($json['hostname']) && is_string($json['hostname'])
                ? strtolower(Support::trim($json['hostname']))
                : '';
            if ($respHost !== '' && $respHost !== strtolower($expectedHost)) {
                return ['state' => 'fail', 'code' => 'hostname_mismatch', 'message' => 'Turnstile 域名校验不匹配。'];
            }
        }

        return ['state' => 'pass', 'code' => 'ok', 'message' => '验证通过。'];
    }

    /**
     * Renders self-contained challenge widget markup (passive / local ALTCHA-PoW / Turnstile).
     *
     * @param array<string, mixed> $config
     */
    public static function renderFormMarkup(
        string $scope,
        array $config,
        string $challengeEndpointUrl,
        ?Options $options = null
    ): string {
        $safeScope = in_array($scope, ['login', 'comment', 'search'], true) ? $scope : 'comment';
        $modeKey = $safeScope === 'login' ? 'loginChallengeMode' : 'commentGuardMode';
        $mode = (string) ($config[$modeKey] ?? 'passive');
        if ($mode === 'off') {
            return '';
        }

        $tsToken = Support::escHtml(self::createPassiveToken($safeScope, null, $options));
        $html =
            '<input type="hidden" name="'
            . self::TS_FIELD
            . '" value="'
            . $tsToken
            . '">'
            . '<div style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden;" aria-hidden="true">'
            . '<label>Website <input type="text" name="'
            . self::HP_FIELD
            . '" value="" tabindex="-1" autocomplete="off"></label>'
            . '</div>';

        if ($mode === 'pow') {
            $uiMode = (string) ($config[$safeScope === 'login' ? 'loginPowUi' : 'commentPowUi'] ?? 'auto');
            $safeUrl = Support::escUrl($challengeEndpointUrl);
            $widgetId = 'sk-pow-' . $safeScope;
            $labelText = $uiMode === 'auto'
                ? '本地安全校验准备就绪（无感自动完成）'
                : '点击完成本地安全校验（无需拼图）';
            $html .=
                '<div class="sk-pow-box" id="'
                . $widgetId
                . '" data-sk-pow-url="'
                . $safeUrl
                . '"'
                . ' data-sk-pow-scope="'
                . $safeScope
                . '" data-sk-pow-ui="'
                . Support::escHtml($uiMode)
                . '"'
                . ' style="margin:10px 0;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;background:#f9fafb;'
                . 'font-size:13px;color:#374151;display:flex;align-items:center;gap:8px;">'
                . '<input type="hidden" name="'
                . self::POW_FIELD
                . '" value="">'
                . (
                    $uiMode === 'checkbox'
                        ? '<input type="checkbox" class="sk-pow-cb" aria-label="安全验证">'
                        : '<span class="sk-pow-dot" style="width:8px;height:8px;border-radius:50%;background:#10b981;display:inline-block;"></span>'
                )
                . '<span class="sk-pow-status" aria-live="polite">'
                . Support::escHtml($labelText)
                . '</span>'
                . '</div>'
                . self::powInlineScript();
        } elseif ($mode === 'turnstile') {
            $siteKey = Support::escHtml((string) ($config['turnstileSiteKey'] ?? ''));
            if ($siteKey !== '') {
                $html .=
                    '<div class="cf-turnstile" data-sitekey="'
                    . $siteKey
                    . '" style="margin:10px 0;"></div>'
                    . '<script data-no-delay="1" src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>';
            }
        }

        return $html;
    }

    /**
     * Compact, zero-CDN inline client script for ALTCHA v1 local SHA-256 PoW.
     * Prefers Web Worker + WebCrypto subtle.digest; falls back to compact pure-JS SHA-256 on plain HTTP.
     * Exposes idempotent window.__skBindPow(root) for PJAX re-mounts and supports data-sk-pow-autostart="1".
     */
    public static function powInlineScript(): string
    {
        return <<<'HTML'
            <script data-no-delay="1">
            (function(){
              if (window.__skBindPow) return;
              function submitForm(f){HTMLFormElement.prototype.submit.call(f);}
              function rrot(n,x){return (x>>>n)|(x<<(32-n));}
              function sha256Hex(str){
                var bytes=[]; for(var i=0;i<str.length;i++){var c=str.charCodeAt(i); if(c<128)bytes.push(c); else if(c<2048)bytes.push((c>>6)|192,(c&63)|128); else bytes.push((c>>12)|224,((c>>6)&63)|128,(c&63)|128);}
                var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
                var H=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225];
                var bitLen=bytes.length*8; bytes.push(128); while((bytes.length%64)!==56)bytes.push(0);
                var hi=Math.floor(bitLen/4294967296), lo=bitLen>>>0;
                bytes.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);
                var W=new Array(64);
                for(var j=0;j<bytes.length;j+=64){
                  for(var t=0;t<16;t++) W[t]=(bytes[j+t*4]<<24)|(bytes[j+t*4+1]<<16)|(bytes[j+t*4+2]<<8)|bytes[j+t*4+3];
                  for(t=16;t<64;t++){var s0=rrot(7,W[t-15])^rrot(18,W[t-15])^(W[t-15]>>>3); var s1=rrot(17,W[t-2])^rrot(19,W[t-2])^(W[t-2]>>>10); W[t]=(W[t-16]+s0+W[t-7]+s1)>>>0;}
                  var a=H[0],b=H[1],c0=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
                  for(t=0;t<64;t++){var S1=rrot(6,e)^rrot(11,e)^rrot(25,e); var ch=(e&f)^((~e)&g); var temp1=(h+S1+ch+K[t]+W[t])>>>0; var S0=rrot(2,a)^rrot(13,a)^rrot(22,a); var maj=(a&b)^(a&c0)^(b&c0); var temp2=(S0+maj)>>>0; h=g;g=f;f=e;e=(d+temp1)>>>0;d=c0;c0=b;b=a;a=(temp1+temp2)>>>0;}
                  H[0]=(H[0]+a)>>>0;H[1]=(H[1]+b)>>>0;H[2]=(H[2]+c0)>>>0;H[3]=(H[3]+d)>>>0;H[4]=(H[4]+e)>>>0;H[5]=(H[5]+f)>>>0;H[6]=(H[6]+g)>>>0;H[7]=(H[7]+h)>>>0;
                }
                return H.map(function(v){return ('00000000'+v.toString(16)).slice(-8);}).join('');
              }
              async function solve(box){
                var url=box.getAttribute('data-sk-pow-url'), input=box.querySelector('input[name="altcha"]'), st=box.querySelector('.sk-pow-status'), cb=box.querySelector('.sk-pow-cb'), btn=box.closest('form')?box.closest('form').querySelector('button[type="submit"],input[type="submit"]'):null;
                if(!url||!input||box.getAttribute('data-sk-busy')==='1') return false;
                if(box.getAttribute('data-sk-done')==='1') return true;
                box.setAttribute('data-sk-busy','1'); if(st) st.textContent='正在进行本地安全校验…';
                try{
                  var r=await fetch(url,{credentials:'same-origin',cache:'no-store'});
                  if(!r.ok) throw new Error('HTTP '+r.status);
                  var ch=await r.json(); var found=-1;
                  if(window.crypto&&crypto.subtle&&typeof Worker!=='undefined'&&typeof Blob!=='undefined'){
                    var wCode="self.onmessage=async function(e){var d=e.data,enc=new TextEncoder();for(var n=0;n<=d.maxnumber;n++){var buf=await crypto.subtle.digest('SHA-256',enc.encode(d.salt+n));var a=new Uint8Array(buf),h='';for(var i=0;i<a.length;i++)h+=(a[i]<16?'0':'')+a[i].toString(16);if(h===d.challenge){self.postMessage(n);return;}}self.postMessage(-1);};";
                    var blob=new Blob([wCode],{type:'application/javascript'}), wUrl=URL.createObjectURL(blob), w=new Worker(wUrl);
                    found=await new Promise(function(res){w.onmessage=function(ev){w.terminate();URL.revokeObjectURL(wUrl);res(ev.data);};w.onerror=function(){w.terminate();URL.revokeObjectURL(wUrl);res(-1);};w.postMessage(ch);});
                  }
                  if(found<0){for(var n=0;n<=ch.maxnumber;n++){if(sha256Hex(ch.salt+n)===ch.challenge){found=n;break;}}}
                  if(found<0) throw new Error('solve failed');
                  input.value=btoa(JSON.stringify({algorithm:ch.algorithm,challenge:ch.challenge,number:found,salt:ch.salt,signature:ch.signature}));
                  box.setAttribute('data-sk-done','1'); box.classList.add('is-done');
                  if(st) st.textContent='安全校验已通过，正在继续…';
                  if(cb){cb.checked=true;cb.disabled=true;}
                  if(btn&&btn.disabled) btn.disabled=false;
                  return true;
                }catch(err){box.classList.add('is-error');if(st) st.textContent='安全校验失败，请点击重试';if(cb)cb.checked=false;return false;}
                finally{box.setAttribute('data-sk-busy','0');}
              }
              window.__skBindPow = function(root){
                var scope = (root && root.querySelectorAll) ? root : document;
                scope.querySelectorAll('.sk-pow-box').forEach(function(box){
                  if(box.getAttribute('data-sk-bound')==='1') return;
                  box.setAttribute('data-sk-bound','1');
                  var ui=box.getAttribute('data-sk-pow-ui'), autoStart=box.getAttribute('data-sk-pow-autostart')==='1', cb=box.querySelector('.sk-pow-cb'), form=box.closest('form');
                  if(cb){cb.addEventListener('change',function(){if(cb.checked)solve(box);});}
                  if(ui==='auto'&&form){
                    var started=false;
                    form.addEventListener('focusin',function(){if(!started){started=true;solve(box);}});
                    form.addEventListener('submit',function(ev){
                      if(box.getAttribute('data-sk-done')!=='1'){ev.preventDefault();solve(box).then(function(ok){if(ok)submitForm(form);});}
                    });
                  }
                  if(autoStart&&form){
                    solve(box).then(function(ok){
                      if(ok && box.getAttribute('data-sk-autosubmitted')!=='1'){
                        box.setAttribute('data-sk-autosubmitted','1');
                        setTimeout(function(){submitForm(form);},120);
                      }
                    });
                  }
                });
              };
              window.__skPowInit = true;
              if(document.readyState==='loading'){
                document.addEventListener('DOMContentLoaded',function(){window.__skBindPow(document);});
              }else{
                window.__skBindPow(document);
              }
            })();
            </script>
            HTML;
    }

    private static function derivePowKey(int $expires, string $scope, int $maxNumber, ?Options $options): string
    {
        $master = Support::deriveKey('altcha_pow', $options);
        if ($master === '') {
            return '';
        }

        return hash_hmac('sha256', $expires . '|' . $scope . '|' . $maxNumber, $master, true);
    }

    /**
     * @return array{ok: bool, status: int, body: string}
     */
    private static function postTurnstileHttps(string $postFields): array
    {
        if (!function_exists('curl_init')) {
            return ['ok' => false, 'status' => 0, 'body' => ''];
        }
        $ch = curl_init(self::TURNSTILE_VERIFY_URL);
        if ($ch === false) {
            return ['ok' => false, 'status' => 0, 'body' => ''];
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $postFields,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 4,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS
        ]);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        unset($ch);

        if ($errno !== 0 || !is_string($raw) || strlen($raw) > 16384) {
            return ['ok' => false, 'status' => $status, 'body' => ''];
        }

        return ['ok' => true, 'status' => $status, 'body' => $raw];
    }
}
