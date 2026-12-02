<?php

use KeycloakAuth\Client;
use LimeSurvey\PluginManager\AuthPluginBase;

final class KeycloakAuth extends AuthPluginBase
{
    protected $storage = 'DbStorage';
    protected static $name = 'KeycloakAuth';
    protected static $description = 'Keycloak Authentication for LimeSurvey';
    public $allowedPublicMethods = [];
    protected $encryptedSettings = ['client_secret'];

    protected $settings = [
        'login_title' => ['type' => 'string', 'label' => 'Authentication method name'],
        'login_button_caption' => ['type' => 'string', 'label' => 'Keycloak sign-in button caption'],
        'login_description' => ['type' => 'text', 'label' => 'Optional instructions on the login form'],
        'issuer' => ['type' => 'string', 'label' => 'Keycloak realm issuer URL'],
        'client_id' => ['type' => 'string', 'label' => 'Client ID'],
        'client_secret' => ['type' => 'password', 'label' => 'Client secret'],
        'callback_url' => ['type' => 'string', 'label' => 'Public LimeSurvey admin login URL'],
        'logout_return_url' => ['type' => 'string', 'label' => 'Optional return URL after Keycloak logout'],
        'allow_http_return' => ['type' => 'checkbox', 'label' => 'Allow HTTP callback and logout return URLs for local development'],
        'is_default' => ['type' => 'checkbox', 'label' => 'Preselect this method on the login form'],
        'autocreate' => ['type' => 'checkbox', 'label' => 'Create accounts on first login', 'default' => '1'],
        'survey_creation' => ['type' => 'checkbox', 'label' => 'Allow new accounts to create surveys'],
        'allow_superadmins' => [
            'type' => 'checkbox',
            'label' => 'Allow Keycloak login for superadministrators other than UID 1',
            'default' => '0',
        ],
        'allow_initial_admin' => ['type' => 'checkbox', 'label' => 'Allow Keycloak login for the initial admin (UID 1)'],
    ];

    private static string $loginTitle = '';
    private bool $startLogin = false;
    private bool $callback = false;
    private bool $keycloakLogout = false;

    public function init()
    {
        require_once __DIR__ . '/vendor/autoload.php';
        foreach (['beforeLogin', 'newLoginForm', 'newUserSession', 'beforeLogout', 'afterLogout'] as $event) {
            $this->subscribe($event);
        }
    }

    public static function getAuthMethodName()
    {
        return self::$loginTitle;
    }

    public function getPluginSettings($getValues = true)
    {
        $settings = parent::getPluginSettings($getValues);
        $loginUrl = App()->createAbsoluteUrl('admin/authentication/sa/login');
        $settings['callback_url']['help'] = gT('Admin login route for this installation') . ' &mdash; ' . CHtml::encode($loginUrl);
        return $settings;
    }

    private function setting(string $key): string
    {
        $env = getenv('KEYCLOAK_' . strtoupper($key));
        $value = $env !== false && $env !== '' ? $env : (string) $this->get($key);
        if ($key === 'issuer' && $value === '') {
            $base = rtrim((string) getenv('KEYCLOAK_URL'), '/');
            $realm = trim((string) getenv('KEYCLOAK_REALM'));
            if ($base !== '' && $realm !== '') {
                return $base . '/realms/' . rawurlencode($realm);
            }
        }
        return $value;
    }

    private function configured(): bool
    {
        foreach (['login_title', 'issuer', 'client_id', 'client_secret', 'callback_url'] as $key) {
            if (trim($this->setting($key)) === '') {
                return false;
            }
        }
        return true;
    }

    public function beforeLogin()
    {
        $request = App()->request;
        $isGet = $request->getRequestType() === 'GET';
        $state = $request->getQuery('state');
        $this->callback = $isGet && is_string($state) && str_starts_with($state, Client::STATE_PREFIX);
        $this->startLogin = ($isGet && $request->getQuery('authMethod') === __CLASS__
                && $request->getQuery('showKeycloakForm') !== '1')
            || ($request->getIsPostRequest() && $request->getPost('authMethod') === __CLASS__
                && $request->getPost('login_submit') !== null);
        if ($this->callback || $this->startLogin) {
            $this->setAuthPlugin();
            return;
        }
        if ($this->get('is_default') && $this->configured()) {
            $this->getEvent()->set('default', __CLASS__);
        }
    }

    public function newLoginForm()
    {
        if ($this->configured()) {
            self::$loginTitle = $this->setting('login_title');
            $caption = trim($this->setting('login_button_caption'));
            if ($caption === '') {
                $caption = gT('Authenticate with Keycloak');
            }
            $this->getEvent()->getContent($this)
                ->addContent(CHtml::encode($this->setting('login_description')))
                ->addContent(CHtml::tag(
                    'span',
                    ['id' => 'keycloak-auth-login-caption', 'hidden' => true],
                    CHtml::encode($caption)
                ));
            App()->clientScript->registerScript('KeycloakAuth.loginForm', <<<'JS'
                const $form = $('#loginform');
                const caption = $form.find('#keycloak-auth-login-caption').text();
                if (caption) {
                    $form.find('button[name="login_submit"]').text(caption);
                    $form.find('.login-submit a[href*="forgotpassword"]').hide();
                }

                $form.on('change', 'select[name="authMethod"]', function () {
                    const url = new URL(this.form.getAttribute('action'), document.baseURI);
                    url.searchParams.set('authMethod', this.value);
                    if (this.value === 'KeycloakAuth') {
                        url.searchParams.set('showKeycloakForm', '1');
                    }
                    const language = this.form.elements.loginlang?.value;
                    if (language && language !== 'default') {
                        url.searchParams.set('loginlang', language);
                    }
                    window.location.replace(url.href);
                });
                JS);
        }
    }

    public function newUserSession()
    {
        if ($this->getEvent()->get('identity')->plugin !== __CLASS__) {
            return;
        }
        if ((!$this->startLogin && !$this->callback) || !$this->configured()) {
            $this->setAuthFailure(self::ERROR_AUTH_METHOD_INVALID);
            return;
        }
        try {
            $client = $this->client();
            if (!$this->callback) {
                $client->begin();
                return;
            }
            $this->signIn($client->finish());
        } catch (Throwable $e) {
            // Provider and database exceptions can contain tokens or personal data.
            $where = basename($e->getFile()) . ':' . $e->getLine();
            $this->log('Keycloak login failed (' . get_class($e) . " at $where).", CLogger::LEVEL_WARNING);
            $this->setAuthFailure(self::ERROR_AUTH_METHOD_INVALID, gT('Keycloak sign-in failed. Try again or contact your administrator.'));
        }
    }

    private function client(): Client
    {
        return new Client(
            $this->configuredUrl('issuer'),
            $this->setting('client_id'),
            $this->setting('client_secret'),
            $this->configuredUrl('callback_url')
        );
    }

    private function configuredUrl(string $key): string
    {
        $url = trim($this->setting($key));
        $parts = parse_url($url);
        $scheme = $parts['scheme'] ?? '';
        $allowHttp = $scheme === 'http' && $key !== 'issuer' && $this->get('allow_http_return');
        if (!filter_var($url, FILTER_VALIDATE_URL) || ($scheme !== 'https' && !$allowHttp)
            || isset($parts['user']) || isset($parts['fragment']) || ($key === 'issuer' && isset($parts['query']))) {
            throw new InvalidArgumentException("Invalid URL for $key.");
        }
        return $url;
    }

    private function signIn(object $profile): void
    {
        $username = $profile->preferred_username ?? '';
        if (!is_string($username) || trim($username) === '') {
            $this->setAuthFailure(self::ERROR_USERNAME_INVALID, gT('Keycloak did not supply a username.'));
            return;
        }
        $name = trim($profile->name ?? '');
        $email = trim($profile->email ?? '');
        $user = $this->api->getUserByName($username);
        if ($user === null) {
            if (!$this->get('autocreate', null, null, true)) {
                $this->setAuthFailure(self::ERROR_USERNAME_INVALID, gT('Ask your administrator to create your LimeSurvey account.'));
                return;
            }
            if ($email === '') {
                $this->setAuthFailure(self::ERROR_INVALID_EMAIL, gT('Your Keycloak profile needs an email address to create a LimeSurvey account.'));
                return;
            }
            $user = $this->createAccount($username, $name, $email);
        } else {
            $initialAdmin = (int) $user->uid === 1;
            if (!$user->canLogin() || ($initialAdmin && !$this->get('allow_initial_admin'))) {
                $this->setAuthFailure(self::ERROR_AUTH_METHOD_INVALID);
                return;
            }
            if ($user->getHaveDbAuthentication()
                && ($initialAdmin || !$this->get('allow_superadmins') || !$user->getIsSuperAdmin())) {
                $this->setAuthFailure(self::ERROR_AUTH_METHOD_INVALID);
                return;
            }
            $changes = [];
            if ($name !== '' && $name !== $user->full_name) {
                $user->full_name = $name;
                $changes[] = 'full_name';
            }
            if ($email !== '' && $email !== $user->email && !$initialAdmin) {
                $user->email = $email;
                $changes[] = 'email';
            }
            if ($changes && !$user->save(true, $changes)) {
                $this->setAuthFailure(self::ERROR_AUTH_METHOD_INVALID, gT('LimeSurvey could not save your Keycloak profile.'));
                return;
            }
        }
        $this->setUsername($user->users_name);
        $this->setAuthSuccess($user);
    }

    private function createAccount(string $username, string $name, string $email): User
    {
        $transaction = App()->db->beginTransaction();
        try {
            $uid = User::insertUser($username, bin2hex(random_bytes(32)), $name, 1, $email);
            if (!is_numeric($uid) || (int) $uid < 1) {
                throw new RuntimeException('LimeSurvey rejected the new account.');
            }
            if ($this->get('survey_creation')) {
                $granted = Permission::model()->insertSomeRecords([
                    'uid' => $uid, 'entity' => 'global', 'entity_id' => 0, 'permission' => 'surveys', 'create_p' => 1,
                ]);
                if (!$granted) {
                    throw new RuntimeException('Could not grant survey creation.');
                }
            }
            $user = User::model()->findByPk($uid);
            if ($user === null) {
                throw new RuntimeException('Could not load the new account.');
            }
            $transaction->commit();
            return $user;
        } catch (Throwable $e) {
            $transaction->rollback();
            throw $e;
        }
    }

    public function beforeLogout()
    {
        $this->keycloakLogout = App()->user->getState('plugin') === __CLASS__;
    }

    public function afterLogout()
    {
        if (!$this->keycloakLogout) {
            return;
        }
        try {
            $url = rtrim($this->configuredUrl('issuer'), '/') . '/protocol/openid-connect/logout';
        } catch (InvalidArgumentException $e) {
            $this->log($e->getMessage(), CLogger::LEVEL_WARNING);
            return;
        }
        try {
            if (trim($this->setting('logout_return_url')) !== '') {
                $url .= '?' . http_build_query([
                    'client_id' => $this->setting('client_id'),
                    'post_logout_redirect_uri' => $this->configuredUrl('logout_return_url'),
                ], '', '&');
            }
        } catch (InvalidArgumentException $e) {
            $this->log($e->getMessage(), CLogger::LEVEL_WARNING);
        }
        App()->request->redirect($url);
    }
}
