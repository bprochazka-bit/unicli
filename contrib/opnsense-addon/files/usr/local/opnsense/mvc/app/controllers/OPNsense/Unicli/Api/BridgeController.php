<?php

/*
 * UniCLI add-on: GET /api/unicli/bridge/fdb
 * The bridges' forwarding tables (learned MAC -> member port), read-only.
 */

namespace OPNsense\Unicli\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class BridgeController extends ApiControllerBase
{
    public function fdbAction()
    {
        $out = (new Backend())->configdRun('unicli bridge fdb');
        $rows = [];
        $bridge = null;
        foreach (explode("\n", (string)$out) as $line) {
            if (strncmp($line, '== ', 3) === 0) {
                $bridge = trim(substr($line, 3));
                continue;
            }
            if ($bridge !== null &&
                preg_match('/^\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s+Vlan\d+\s+(\S+)/', $line, $m)) {
                $rows[] = ['bridge' => $bridge, 'mac' => $m[1], 'member' => $m[2]];
            }
        }
        return ['status' => 'ok', 'rows' => $rows];
    }
}
