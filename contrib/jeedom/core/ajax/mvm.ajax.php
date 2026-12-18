<?php
/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Cyrille Mortier
 */

try {
    require_once dirname(__FILE__) . '/../../../../core/php/core.inc.php';
    include_file('core', 'authentification', 'php');

    if (!isConnect('admin')) {
        throw new Exception(__('401 - Accès non autorisé', __FILE__));
    }

    ajax::init();
    require_once dirname(__FILE__) . '/../class/mvm.class.php';

    $action = init('action');

    switch ($action) {
        case 'join':
            $inviteToken = (string) init('invite_token');
            $nodeName = (string) init('node_name');
            $result = mvm::enrollNode($inviteToken, $nodeName);
            ajax::success($result);
            break;

        case 'applyNetworkOptions':
            $useSharedDns = ((string) init('use_shared_dns', '0') === '1');
            $exitNode = (string) init('exit_node', '');
            mvm::applyConfiguredNetworkOptions($useSharedDns, $exitNode);
            $telemetry = mvm::refreshMeshTelemetry();
            ajax::success(array(
                'telemetry' => $telemetry,
            ));
            break;

        case 'refresh':
        case 'status':
            $telemetry = mvm::refreshMeshTelemetry();
            ajax::success($telemetry);
            break;

        default:
            throw new Exception(__('Aucune méthode AJAX correspondante à : ', __FILE__) . $action);
    }
} catch (Throwable $e) {
    ajax::error(displayException($e), $e->getCode());
}
