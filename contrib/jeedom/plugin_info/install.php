<?php
/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Cyrille Mortier
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

require_once dirname(__FILE__) . '/../../../core/php/core.inc.php';
require_once dirname(__FILE__) . '/../core/class/mvm.class.php';

/**
 * Initialisation des valeurs de configuration par défaut sans écraser l'existant.
 */
function mvm_init_default_config() {
    if (config::byKey('node_name', 'mvm', '') === '') {
        $hostname = gethostname();
        $cleanHost = preg_replace('/[^A-Za-z0-9._-]/', '-', is_string($hostname) ? $hostname : 'jeedom');
        $cleanHost = trim((string) $cleanHost, '.-_');
        if ($cleanHost === '') {
            $cleanHost = 'jeedom';
        }
        config::save('node_name', substr($cleanHost, 0, 63), 'mvm');
    }
    if (config::byKey('use_shared_dns', 'mvm', null) === null) {
        config::save('use_shared_dns', '0', 'mvm');
    }
    if (config::byKey('exit_node', 'mvm', null) === null) {
        config::save('exit_node', '', 'mvm');
    }
    if (config::byKey('auto_create_peers', 'mvm', null) === null) {
        config::save('auto_create_peers', '0', 'mvm');
    }
}

/**
 * Hook exécuté lors de la première installation du plugin MVM dans Jeedom.
 */
function mvm_install() {
    log::add('mvm', 'info', 'Installation du plugin MVM (rust-mesh v0.16.7)');
    mvm_init_default_config();
    $eqLogic = mvm::ensureLocalNodeEqLogic();
    mvm::ensureLocalNodeCommands($eqLogic);
    try {
        mvm::refreshMeshTelemetry();
    } catch (Throwable $e) {
        log::add('mvm', 'debug', 'Rafraîchissement initial différé (dépendances non encore installées) : ' . $e->getMessage());
    }
}

/**
 * Hook exécuté lors de la mise à jour du plugin MVM dans Jeedom.
 */
function mvm_update() {
    log::add('mvm', 'info', 'Mise à jour du plugin MVM (rust-mesh v0.16.7)');
    mvm_init_default_config();
    $eqLogic = mvm::ensureLocalNodeEqLogic();
    mvm::ensureLocalNodeCommands($eqLogic);

    foreach (eqLogic::byType('mvm') as $eq) {
        if ($eq->getLogicalId() === mvm::LOCAL_LOGICAL_ID || $eq->getConfiguration('role', '') === 'local') {
            mvm::ensureLocalNodeCommands($eq);
        } elseif ($eq->getConfiguration('role', '') === 'peer') {
            mvm::ensurePeerCommands($eq);
        }
    }

    try {
        mvm::refreshMeshTelemetry();
    } catch (Throwable $e) {
        log::add('mvm', 'debug', 'Rafraîchissement post-mise à jour ignoré : ' . $e->getMessage());
    }
}

/**
 * Hook exécuté lors de la suppression du plugin MVM dans Jeedom.
 */
function mvm_remove() {
    log::add('mvm', 'info', 'Désinstallation du plugin MVM : arrêt du tunnel géré par Jeedom');
    try {
        mvm::deamon_stop();
    } catch (Throwable $e) {
        log::add('mvm', 'warning', 'Impossible d\'arrêter le démon lors de la désinstallation : ' . $e->getMessage());
    }
}
