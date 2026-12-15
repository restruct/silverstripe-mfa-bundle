<?php

namespace Restruct\MfaBrowser;

use SilverStripe\Admin\AdminRootController;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPResponse;

/**
 * BROWSER-TEST FIXTURE ONLY - answers GET /mfab-admin-urls with every admin URL this host routes, as
 * {"admin/pages": "SilverStripe\\CMS\\Controllers\\CMSMain", ...}: AdminRootController's rules (built
 * from every admin controller) and the Director's own admin/ rules. profile.spec.ts checks each of
 * them as a member without CMS access, so a section added by any module is covered without listing it.
 * Routed by fixtures/_config/variant.yml; see MfaBSeed for why this never loads in a real install.
 */
class MfaBAdminUrls extends Controller
{
    public function index(): HTTPResponse
    {
        $urls = ['admin' => AdminRootController::class];
        foreach (AdminRootController::rules() as $rule => $class) {
            $urls['admin/' . $this->segment((string) $rule)] = (string) $class;
        }
        foreach (Director::config()->get('rules') as $rule => $target) {
            $path = $this->segment((string) $rule);
            if (strpos($path, 'admin/') === 0 && !isset($urls[$path])) {
                $urls[$path] = is_array($target) ? (string) ($target['Controller'] ?? 'route') : (string) $target;
            }
        }
        return HTTPResponse::create(json_encode($urls))->addHeader('Content-Type', 'application/json');
    }

    /** "pages/edit//$Action/$ID" -> "pages/edit" */
    private function segment(string $rule): string
    {
        return rtrim((string) preg_replace('#(//|/\$).*$#', '', $rule), '/');
    }
}
