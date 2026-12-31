<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use Typecho\Plugin as TypechoPlugin;
use TypechoPlugin\SecurityKit\Plugin;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;
use Widget\Options;

final class MetadataAndLifecycleTest extends TypechoSqliteTestCase
{
    public function testPluginInfoMatchesTypechoParserContract(): void
    {
        $pluginFile = dirname(__DIR__) . '/Plugin.php';
        $info = TypechoPlugin::parseInfo($pluginFile);

        $this->assertSame('1.0.0', $info['version']);
        $this->assertSame('web.casa', $info['author']);
        $this->assertSame('https://web.casa/typecho', $info['homepage']);
        $this->assertTrue((bool) $info['activate']);
        $this->assertTrue((bool) $info['deactivate']);
        $this->assertTrue((bool) $info['config']);
        $this->assertStringContainsString('Typecho安全卫士', (string) $info['description']);
    }

    public function testActivateAndDeactivateAreSymmetricAndPreserveData(): void
    {
        $msg = Plugin::activate();
        $this->assertStringContainsString('Typecho安全卫士', $msg);

        $this->db->query(
            $this->db->insert('table.securitykit_bans')
                ->rows([
                    'ip_cidr' => '198.51.100.77',
                    'list_type' => 'block',
                    'source' => 'manual',
                    'reason' => 'test persist',
                    'hit_count' => 0,
                    'expires_at' => 0,
                    'created_at' => time()
                ])
        );

        Plugin::deactivate();

        $row = $this->db->fetchRow(
            $this->db->select('ip_cidr')->from('table.securitykit_bans')->where('ip_cidr = ?', '198.51.100.77')
        );
        $this->assertIsArray($row);
        $this->assertSame('198.51.100.77', $row['ip_cidr']);

        $options = Options::alloc();
        $opts = $this->db->fetchRow(
            $this->db->select('value')->from('table.options')->where('name = ?', 'actionTable')->where('user = ?', 0)
        );
        $this->assertIsArray($opts);
        $this->assertStringNotContainsString('securitykit-admin', (string) $opts['value']);
        $this->assertStringNotContainsString('securitykit-public', (string) $opts['value']);
        $this->assertNotNull($options);
    }

    public function testConfigValidationAndAdvancedCounter(): void
    {
        $defaults = ConfigManager::defaults();
        $this->assertSame(0, ConfigManager::countActiveAdvanced($defaults));
        $this->assertSame([], ConfigManager::validate($defaults));

        $bad = $defaults;
        $bad['hideAdminEnabled'] = '1';
        $bad['hideAdminSecret'] = '123';
        $bad['loginChallengeMode'] = 'turnstile';
        $bad['trustedProxies'] = 'not-an-ip';
        $bad['webhookUrl'] = 'ftp://example.com/hook';
        $bad['emailEnabled'] = '1';
        $bad['emailTo'] = 'bad-email';

        $errors = ConfigManager::validate($bad);
        $this->assertGreaterThanOrEqual(5, count($errors));

        $adv = $defaults;
        $adv['trustCloudflare'] = '1';
        $adv['disableThemeEditor'] = '0';
        $this->assertSame(2, ConfigManager::countActiveAdvanced($adv));

        $checkMsg = Plugin::configCheck($bad);
        $this->assertNotSame('', $checkMsg);
    }

    public function testEveryConfigDefaultHasMatchingFormInput(): void
    {
        $form = new \Typecho\Widget\Helper\Form();
        Plugin::config($form);

        foreach (array_keys(ConfigManager::defaults()) as $key) {
            $input = $form->getInput($key);
            $this->assertNotNull($input, 'Missing Plugin::config() input for ConfigManager key: ' . $key);
        }
    }
}
