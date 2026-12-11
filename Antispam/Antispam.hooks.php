<?php

/**
 * @psalm-suppress UnusedClass Registered via Hooks in extension.json
 */
class CTHooks
{
    /**
     * Upload spam test
     * UploadBase $upload
     * string $mime
     * bool|array $error
     * @return void
     */
    public static function onUploadFilter($upload, $mime, &$error)
    {
        global $wgRequest, $wgCTExtName, $wgCTMinEditCount;
        $user = RequestContext::getMain()->getUser();

        # Skip spam check if error exists already
        if ($error !== true) {
            return;
        }

        $allowUpload = true;

        // Skip antispam test if user is member of special group
        if ( $user->isAllowed('cleantalk-bypass') ) {
            return;
        }

        // Skip antispam test for user with getEditCount() more than setted value
        $edit_count = $user->getEditCount();
        if ( isset($edit_count) && $edit_count > $wgCTMinEditCount ) {
            return;
        }

        // Check
        $ctResult = CTBody::onSpamCheck(
            'check_message',
            array(
                'message' => $wgRequest->getVal('wpUploadDescription'),
                'sender_email' => $user->mEmail,
                'sender_nickname' => $user->mName,
            )
        );
        if ( $ctResult->errno != 0 ) {
            if (CTBody::JSTest() != 1) {
                $ctResult->allow = 0;
                $ctResult->comment = "Forbidden. Please, enable Javascript.";
                $allowUpload = false;
            } else {
                $ctResult->allow = 1;
                $allowUpload = true;
            }
        }

        // Disallow edit with CleanTalk comment
        if (!$allowUpload || $ctResult->allow == 0) {
            // Converting links to wikitext format
            $errorText = preg_replace("(<a\shref=\"([^\s]+)\".+>([a-f0-9]+)</a>)", "[$1 $2]", $ctResult->comment);

            // Fill $error parameter as array with error text
            $error = array($errorText);
        }

        if ($ctResult->inactive === 1) {
            CTBody::SendAdminEmail($wgCTExtName, $ctResult->comment);
        }

        return;
    }

    /**
     * Edit spam test
     * @return bool
     */
    public static function onEditFilter($editor, $text, $section, &$error, $summary)
    {
        global $wgCTExtName, $wgCTNewEditsOnly, $wgCTMinEditCount;
        $user = $editor->getArticle()->getContext()->getUser();

        $allowEdit = true;
        $isNew = $editor->getExpectedParentRevision() === null;

        // Skip antispam test if editor member of special group
        if ( $editor->getArticle()->getContext()->getUser()->isAllowed('cleantalk-bypass') ) {
            return $allowEdit;
        }

        // Skip antispam test of not new edit if flag is set
        if ( $wgCTNewEditsOnly && !$isNew) {
            return $allowEdit;
        }

        // Skip antispam test if user is member of special group
        if ( $user->isAllowed('cleantalk-bypass') ) {
            return $allowEdit;
        }

        // Skip antispam test for user with getEditCount() more than setted value
        $edit_count = $editor->getArticle()->getContext()->getUser()->getEditCount();
        if ( isset($edit_count) && $edit_count > $wgCTMinEditCount ) {
            return $allowEdit;
        }

        // Check
        $ctResult = CTBody::onSpamCheck(
            'check_message',
            array(
                'message' => $editor->getTitle()->getText() . "\n \n" . $summary . "\n \n" . $text,
                'sender_email' => $editor->getArticle()->getContext()->getUser()->mEmail,
                'sender_nickname' => $editor->getArticle()->getContext()->getUser()->mName,
            )
        );

        // Allow edit if we have any API errors
        /*if ( $ctResult->errno != 0 ) {
            return $allowEdit;
        }*/
        if ( $ctResult->errno != 0 ) {
            if (CTBody::JSTest() != 1) {
                $ctResult->allow = 0;
                $ctResult->comment = "Forbidden. Please, enable Javascript.";
                $allowEdit = false;
            } else {
                $ctResult->allow = 1;
                $allowEdit = true;
            }
        }

        // Disallow edit with CleanTalk comment
        if (!$allowEdit || $ctResult->allow == 0) {
            $error = $ctResult->comment;

            // Converting links to wikitext format
            $error = preg_replace("(<a\shref=\"([^\s]+)\".+>([a-f0-9]+)</a>)", "[$1 $2]", $error);

            // MediaWiki\Html\Html since MW 1.40; the global Html alias was removed in MW 1.44
            $html = class_exists('MediaWiki\Html\Html') ? 'MediaWiki\Html\Html' : 'Html';
            $error = $html::openElement('div', array( 'class' => 'errorbox' )) .
               $error .
               $html::closeElement('div') . "\n" .
               $html::element('br', array( 'clear' => 'all' )) . "\n";
        }

        if ($ctResult->inactive === 1) {
            CTBody::SendAdminEmail($wgCTExtName, $ctResult->comment);
        }

        return $allowEdit;
    }

    /**
     * Account spam test
     * @return bool
     */
    public static function onAbortNewAccount($user, &$message)
    {
        global $wgCTExtName;

        $allowAccount = true;

        // Check
        $ctResult = CTBody::onSpamCheck(
            'check_newuser',
            array(
                'sender_email' => $user->mEmail,
                'sender_nickname' => $user->mName,
            )
        );
        // Allow account if we have any API errors
        if ( $ctResult->errno != 0 ) {
            if (CTBody::JSTest() != 1) {
                $ctResult->allow = 0;
                $ctResult->comment = "Forbidden. Please, enable Javascript.";
            } else {
                $ctResult->allow = 1;
            }
        }

        // Disallow account with CleanTalk comment
        if ($ctResult->allow == 0) {
            $allowAccount = false;
            $message = $ctResult->comment;
        }

        if ($ctResult->inactive === 1) {
            CTBody::SendAdminEmail($wgCTExtName, $ctResult->comment);
        }

        return $allowAccount;
    }
    /**
     * Page move spam test.
     * No class type hints: Title/User live in different namespaces across
     * MediaWiki versions (the global Title alias was removed in MW 1.44).
     *
     * @param \Title|\MediaWiki\Title\Title $title
     * @param \Title|\MediaWiki\Title\Title $newtitle
     * @param \User|\MediaWiki\User\User $user
     * @param string|null $reason Passed since MW 1.35
     * @param \Status|\MediaWiki\Status\Status|null $status Passed since MW 1.35
     * @return bool
     */
    public static function onTitleMove($title, $newtitle, $user, $reason = null, &$status = null)
    {
        global $wgCTExtName, $wgRequest;

        // Skip antispam test if user is member of special group
        if ( $user->isAllowed('cleantalk-bypass') ) {
            return true;
        }

        // Moves performed by background jobs (e.g. Translate's MoveTranslatableBundleJob) carry no
        // visitor data (IP, cookies, JS), so the check would always fail there.
        if ( ! self::isRequestFromUser($user) ) {
            return true;
        }

        //collect message
        $page_chunk = $newtitle->getPartialURL();
        if ($reason === null && is_object($wgRequest) && method_exists($wgRequest, 'getVal')) {
            $reason = $wgRequest->getVal('wpReason');
        }
        $reason = empty($reason) ? '' : ' ' . $reason;
        $msg = $page_chunk . $reason;

        // Check
        $ctResult = CTBody::onSpamCheck(
            'check_message',
            array(
            'message'         => $msg,
            'sender_email'    => $user->mEmail,
            'sender_nickname' => $user->mName,
            )
        );
        if ( $ctResult->errno != 0 ) {
            if (CTBody::JSTest() != 1) {
                $ctResult->allow = 0;
                $ctResult->comment = "Forbidden. Please, enable Javascript.";
            } else {
                $ctResult->allow = 1;
            }
        }

        if ($ctResult->inactive === 1) {
            CTBody::SendAdminEmail($wgCTExtName, $ctResult->comment);
        }

        // Disallow move with CleanTalk comment
        if ($ctResult->allow == 0) {
            if (is_object($status)) {
                $status->merge(CTBody::spamStatusFatal($ctResult->comment));
                return false;
            }
            // MW < 1.35 has no $status parameter, the move can be aborted only by an exception
            throw new PermissionsError('move', array(array('rawmessage', $ctResult->comment)));
        }

        return true;
    }

    /**
     * Whether the current web request was made by the given user (not CLI, job runner, etc.).
     *
     * @param \User|\MediaWiki\User\User $user
     * @return bool
     */
    private static function isRequestFromUser($user)
    {
        if (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg' || (defined('MW_ENTRY_POINT') && MW_ENTRY_POINT === 'cli')) {
            return false;
        }

        return RequestContext::getMain()->getUser()->getName() === $user->getName();
    }
    public static function onSkinAfterBottomScripts($skin, &$text)
    {
        global $wgCTShowLink, $wgCTSFW, $wgCTAccessKey;

        $text .= CTBody::AddJSCode();
        CTBody::ctSetCookie();

        $dbr = CTBody::getDBHandler();

        if ( ! $dbr->isReadOnly() ) {
            CTBody::createSettingsTable();
        }

        /* SFW starts */

        if ($wgCTSFW && !$dbr->isReadOnly()) {
            CTBody::createSFWTables();

            $sfw = new CleantalkSFW();

            $settings = CTBody::ctGetSettings();

            if ( $settings !== false ) {
                if (!isset($settings['lastSFWUpdate']) || ($settings['lastSFWUpdate'] && (time() - $settings['lastSFWUpdate'] > 86400))) {
                    $sfw->sfw_update($wgCTAccessKey);
                    CTBody::ctWriteSettings('lastSFWUpdate', time());
                }
                if (!isset($settings['lastSFWSendLogs']) || ($settings['lastSFWSendLogs'] && (time() - $settings['lastSFWSendLogs'] > 3600))) {
                    $sfw->send_logs($wgCTAccessKey);
                    CTBody::ctWriteSettings('lastSFWSendLogs', time());
                }

                /* Check IP here */

                $is_sfw_check = true;
                $sfw->ip_array = (array)CleantalkSFW::ip_get(array('real'), true);
                $http_host = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : '';

                foreach ($sfw->ip_array as $value) {
                    if (isset($_COOKIE['apbct_sfw_pass_key']) && $_COOKIE['apbct_sfw_pass_key'] == md5($value . $wgCTAccessKey)) {
                        $is_sfw_check = false;
                        if ( isset($_COOKIE['apbct_sfw_passed']) && ! headers_sent() ) {
                            CTBody::apbct_cookie__set('apbct_sfw_passed', '0', time() + 86400 * 3, '/', $http_host, false, true, 'Lax');
                            $sfw->sfw_update_logs($value, 'passed');
                        }
                    }
                } unset($value);

                if ($is_sfw_check) {
                    $sfw->check_ip();
                    if ($sfw->result) {
                        $sfw->sfw_update_logs($sfw->blocked_ip, 'blocked');
                        $sfw->sfw_die($wgCTAccessKey);
                    }
                }
                /* Finish checking IP */
            }
        }

        /* SFW ends */

        if ($wgCTShowLink && strpos($text, 'blocked by CleanTalk') === false) {
            $text .= "<div style='width:100%;text-align:center;display: flow-root;'><a href='https://cleantalk.org'>MediaWiki spam</a> blocked by CleanTalk.</div>";
        }
        return true;
    }
}
