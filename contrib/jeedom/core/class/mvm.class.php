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

require_once dirname(__FILE__) . '/../../../../core/php/core.inc.php';

class mvm extends eqLogic {
    public const LOCAL_LOGICAL_ID = 'local_node';
    public const IPC_SOCKET = '/run/rust-mesh/meshd.sock';
    public const CTL_WRAPPER = '/usr/local/bin/jeedom-mvm-ctl';
    public const MESH_BINARY = '/usr/local/bin/mesh';

    public const REGEX_INVITE_TOKEN = '/^(rminv1|rmadmit1)\.[A-Za-z0-9._=-]{8,4096}$/';
    public const REGEX_INVITE_URL = '#^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._:/?\#=%&-]{1,2048}$#';
    public const REGEX_NODE_NAME = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/';
    public const REGEX_EXIT_TARGET = '/^[A-Za-z0-9][A-Za-z0-9._,@-]{0,127}$/';

    /*     * *********************** Dépendances & Démon ************************ */

    /**
     * État des dépendances système (paquet rust-mesh + wrapper jeedom-mvm-ctl).
     *
     * @return array<string, mixed>
     */
    public static function dependancy_info() {
        $return = array();
        $return['log'] = log::getPathToLog(__CLASS__ . '_update');
        $return['progress_file'] = jeedom::getTmpFolder(__CLASS__) . '/dependance';
        if (file_exists($return['progress_file'])) {
            $return['state'] = 'in_progress';
        } elseif (is_executable(self::MESH_BINARY) && is_executable(self::CTL_WRAPPER)) {
            $return['state'] = 'ok';
        } else {
            $return['state'] = 'nok';
        }
        return $return;
    }

    /**
     * Lance l'installation APT/dpkg vérifiée par SHA-256 des dépendances MVM.
     *
     * @return array<string, string>
     */
    public static function dependancy_install() {
        log::remove(__CLASS__ . '_update');
        return array(
            'script' => dirname(__FILE__) . '/../../resources/install_apt.sh ' . jeedom::getTmpFolder(__CLASS__) . '/dependance',
            'log' => log::getPathToLog(__CLASS__ . '_update'),
        );
    }

    /**
     * État du démon rust-mesh supervisé par Jeedom.
     *
     * @return array<string, string>
     */
    public static function deamon_info() {
        $return = array(
            'log' => __CLASS__,
            'state' => 'nok',
            'launchable' => 'ok',
        );

        $dep = self::dependancy_info();
        if (($dep['state'] ?? 'nok') !== 'ok') {
            $return['launchable'] = 'nok';
            $return['launchable_message'] = __('Les dépendances MVM (rust-mesh) ne sont pas installées.', __FILE__);
            return $return;
        }

        try {
            $ds = self::fetchDaemonStatus();
            if ($ds !== null) {
                $state = (string) ($ds['state'] ?? 'unknown');
                if ($state === 'running') {
                    $return['state'] = 'ok';
                } elseif ($state === 'needs-join') {
                    $return['state'] = 'nok';
                    $return['launchable'] = 'nok';
                    $return['launchable_message'] = __('Aucun mesh rejoint : saisissez un jeton d\'invitation dans la configuration du plugin.', __FILE__);
                } elseif ($state === 'revoked') {
                    $return['state'] = 'nok';
                    $return['launchable'] = 'nok';
                    $return['launchable_message'] = __('Ce nœud a été révoqué par l\'autorité du mesh.', __FILE__);
                }
            }
        } catch (Throwable $e) {
            log::add(__CLASS__, 'debug', 'deamon_info: ' . $e->getMessage());
        }

        return $return;
    }

    /**
     * Démarre le service systemd rust-mesh et active le plan de données (`mesh up`).
     */
    public static function deamon_start() {
        $dep = self::dependancy_info();
        if (($dep['state'] ?? 'nok') !== 'ok') {
            throw new Exception(__('Impossible de démarrer le démon MVM : dépendances non installées.', __FILE__));
        }

        log::add(__CLASS__, 'info', 'Démarrage du tunnel MVM (rust-mesh)...');
        self::execCtl(array('up'));

        $i = 0;
        while ($i < 10) {
            $info = self::deamon_info();
            if ($info['state'] === 'ok') {
                break;
            }
            sleep(1);
            $i++;
        }

        try {
            self::applyConfiguredNetworkOptions();
        } catch (Throwable $e) {
            log::add(__CLASS__, 'warning', 'Options réseau MVM non appliquées au démarrage : ' . $e->getMessage());
        }

        self::refreshMeshTelemetry();
    }

    /**
     * Coupe le plan de données MVM (`mesh down`).
     */
    public static function deamon_stop() {
        $dep = self::dependancy_info();
        if (($dep['state'] ?? 'nok') !== 'ok') {
            return;
        }
        log::add(__CLASS__, 'info', 'Arrêt du tunnel MVM (mesh down)...');
        try {
            self::execCtl(array('down'));
        } catch (Throwable $e) {
            log::add(__CLASS__, 'warning', 'Erreur lors de mesh down : ' . $e->getMessage());
        }
        try {
            self::refreshMeshTelemetry();
        } catch (Throwable $e) {
            log::add(__CLASS__, 'debug', 'Rafraîchissement après arrêt ignoré : ' . $e->getMessage());
        }
    }

    /**
     * Tâche périodique Jeedom (toutes les minutes) : rafraîchit la télémétrie du maillage.
     */
    public static function cron() {
        $dep = self::dependancy_info();
        if (($dep['state'] ?? 'nok') !== 'ok') {
            return;
        }
        try {
            self::refreshMeshTelemetry();
        } catch (Throwable $e) {
            log::add(__CLASS__, 'debug', 'cron MVM : ' . $e->getMessage());
        }
    }

    /*     * *********************** Communication IPC & CLI ******************** */

    /**
     * Valide un jeton ou une URL d'invitation MVM sans métacaractères shell.
     */
    public static function isValidInvite(string $invite): bool {
        if ($invite === '' || preg_match('/[\s;|`$()<>\\\\\'"*!{}\[\]]/', $invite)) {
            return false;
        }
        return (bool) (preg_match(self::REGEX_INVITE_TOKEN, $invite) || preg_match(self::REGEX_INVITE_URL, $invite));
    }

    /**
     * Valide un nom de nœud MVM.
     */
    public static function isValidNodeName(string $name): bool {
        if ($name === '' || preg_match('/[\s;|`$()<>\\\\\'"*!{}\[\]]/', $name)) {
            return false;
        }
        return (bool) preg_match(self::REGEX_NODE_NAME, $name);
    }

    /**
     * Valide une cible de nœud de sortie (`auto`, `all`, nom de pair ou liste séparée par virgules).
     */
    public static function isValidExitTarget(string $target): bool {
        if ($target === '' || preg_match('/[\s;|`$()<>\\\\\'"*!{}\[\]]/', $target)) {
            return false;
        }
        return (bool) preg_match(self::REGEX_EXIT_TARGET, $target);
    }

    /**
     * Exécute le wrapper root `/usr/local/bin/jeedom-mvm-ctl` sans invoquer de shell (`/bin/sh`).
     *
     * @param array<int, string> $args
     */
    public static function execCtl(array $args): string {
        $cmd = array_merge(array('sudo', '-n', self::CTL_WRAPPER), array_values($args));
        $descriptors = array(
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        );

        $process = proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($process)) {
            throw new RuntimeException('Impossible de lancer jeedom-mvm-ctl via proc_open.');
        }

        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[2]);

        $exitCode = proc_close($process);
        if ($exitCode !== 0) {
            $errMsg = trim((string) $stderr);
            if ($errMsg === '') {
                $errMsg = trim((string) $stdout);
            }
            throw new RuntimeException(sprintf('jeedom-mvm-ctl (%s) a échoué [code %d] : %s', $args[0] ?? 'unknown', $exitCode, $errMsg));
        }

        return (string) $stdout;
    }

    /**
     * Interroge directement le socket Unix `/run/rust-mesh/meshd.sock` avec `{"cmd":"status"}\n`.
     *
     * @return array<string, mixed>|null
     */
    public static function querySocketStatus(string $socketPath = self::IPC_SOCKET, float $timeoutSec = 2.0): ?array {
        if (!file_exists($socketPath) || !is_readable($socketPath) || !is_writable($socketPath)) {
            return null;
        }

        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client('unix://' . $socketPath, $errno, $errstr, $timeoutSec);
        if (!is_resource($fp)) {
            return null;
        }

        stream_set_timeout($fp, (int) max(1, ceil($timeoutSec)));
        $written = @fwrite($fp, "{\"cmd\":\"status\"}\n");
        if ($written === false) {
            fclose($fp);
            return null;
        }
        @fflush($fp);
        $line = @fgets($fp, 262144);
        fclose($fp);

        if (!is_string($line) || trim($line) === '') {
            return null;
        }

        $decoded = json_decode(trim($line), true);
        if (!is_array($decoded)) {
            return null;
        }

        return self::normalizeDaemonStatus($decoded);
    }

    /**
     * Récupère `DaemonStatus` en privilégiant le socket Unix IPC puis en repli `jeedom-mvm-ctl status-json`.
     *
     * @return array<string, mixed>|null
     */
    public static function fetchDaemonStatus(): ?array {
        $fromSocket = self::querySocketStatus();
        if ($fromSocket !== null) {
            return $fromSocket;
        }

        $raw = self::execCtl(array('status-json'));
        $decoded = json_decode(trim($raw), true);
        if (!is_array($decoded)) {
            return null;
        }
        return self::normalizeDaemonStatus($decoded);
    }

    /**
     * Normalise les trois formats JSON possibles du démon `rust-mesh` en un `DaemonStatus` homogène :
     * 1. Réponse IPC `Response` (`{"ok":true,"status":{...},"meshes":[...]}`)
     * 2. Objet `DaemonStatus` direct (`{"state":"running","mesh":{...}}`) issu de `mesh status --json`
     * 3. Liste multi-mesh (`[{"name":"...","uuid":"...","status":{...}}]`) issue de `mesh status --json`
     *
     * @param array<int|string, mixed> $payload
     * @return array<string, mixed>|null
     */
    public static function normalizeDaemonStatus(array $payload): ?array {
        if (array_key_exists('ok', $payload)) {
            if (!$payload['ok']) {
                $err = isset($payload['error']) ? (string) $payload['error'] : 'Erreur IPC rust-mesh';
                throw new RuntimeException($err);
            }
            if (isset($payload['status']) && is_array($payload['status'])) {
                return $payload['status'];
            }
            if (isset($payload['meshes']) && is_array($payload['meshes']) && isset($payload['meshes'][0]['status']) && is_array($payload['meshes'][0]['status'])) {
                return $payload['meshes'][0]['status'];
            }
            return null;
        }

        if (isset($payload['state']) && is_string($payload['state'])) {
            return $payload;
        }

        if (isset($payload[0]) && is_array($payload[0]) && isset($payload[0]['status']) && is_array($payload[0]['status'])) {
            return $payload[0]['status'];
        }

        return null;
    }

    /**
     * Extrait les indicateurs domotiques Jeedom à partir d'un `DaemonStatus` `rust-mesh`.
     *
     * @param array<string, mixed>|null $daemonStatus
     * @return array<string, mixed>
     */
    public static function extractTelemetry(?array $daemonStatus): array {
        if ($daemonStatus === null) {
            return array(
                'connected' => 0,
                'state' => 'unreachable',
                'mesh_ip' => '',
                'mesh_name' => '',
                'node_name' => '',
                'peers_online' => 0,
                'peers_total' => 0,
                'min_rtt_ms' => 0,
                'peers' => array(),
            );
        }

        $state = (string) ($daemonStatus['state'] ?? 'unknown');
        $mesh = (isset($daemonStatus['mesh']) && is_array($daemonStatus['mesh'])) ? $daemonStatus['mesh'] : array();
        $meshIp = isset($mesh['mesh_ip']) && is_string($mesh['mesh_ip']) ? $mesh['mesh_ip'] : '';
        $meshName = isset($mesh['mesh_name']) && is_string($mesh['mesh_name']) ? $mesh['mesh_name'] : '';
        $nodeName = isset($mesh['node_name']) && is_string($mesh['node_name']) ? $mesh['node_name'] : '';
        $rawPeers = (isset($mesh['peers']) && is_array($mesh['peers'])) ? $mesh['peers'] : array();

        $peersTotal = count($rawPeers);
        $peersOnline = 0;
        $minRtt = null;
        $normalizedPeers = array();

        foreach ($rawPeers as $peer) {
            if (!is_array($peer)) {
                continue;
            }
            $offline = !empty($peer['offline']);
            $online = !$offline;
            if ($online) {
                $peersOnline++;
            }

            $rtt = (isset($peer['rtt_ms']) && is_numeric($peer['rtt_ms'])) ? (int) $peer['rtt_ms'] : null;
            if ($online && $rtt !== null) {
                if ($minRtt === null || $rtt < $minRtt) {
                    $minRtt = $rtt;
                }
            }

            $nodeId = isset($peer['node_id']) ? (string) $peer['node_id'] : '';
            $normalizedPeers[] = array(
                'node_id' => $nodeId,
                'name' => isset($peer['name']) && $peer['name'] !== '' ? (string) $peer['name'] : substr($nodeId, 0, 12),
                'online' => $online ? 1 : 0,
                'mesh_ip' => isset($peer['mesh_ip']) ? (string) $peer['mesh_ip'] : '',
                'rtt_ms' => $rtt ?? 0,
                'path' => isset($peer['path']) && $peer['path'] !== '' ? (string) $peer['path'] : 'inconnu',
                'pq_active' => !empty($peer['pq_active']) ? 1 : 0,
                'version' => isset($peer['version']) ? (string) $peer['version'] : '',
            );
        }

        $connected = ($state === 'running' && $meshIp !== '') ? 1 : 0;

        return array(
            'connected' => $connected,
            'state' => $state,
            'mesh_ip' => $meshIp,
            'mesh_name' => $meshName,
            'node_name' => $nodeName,
            'peers_online' => $peersOnline,
            'peers_total' => $peersTotal,
            'min_rtt_ms' => $minRtt ?? 0,
            'peers' => $normalizedPeers,
        );
    }

    /*     * *********************** Actions Métier MVM ************************* */

    /**
     * Enrôle la box Jeedom dans un maillage MVM à partir d'un jeton ou lien d'invitation.
     *
     * @return array<string, mixed>
     */
    public static function enrollNode(string $invite, string $nodeName = ''): array {
        $invite = trim($invite);
        $nodeName = trim($nodeName);

        if (!self::isValidInvite($invite)) {
            throw new InvalidArgumentException(__('Jeton ou URL d\'invitation MVM invalide.', __FILE__));
        }
        if ($nodeName !== '' && !self::isValidNodeName($nodeName)) {
            throw new InvalidArgumentException(__('Nom de nœud invalide (utilisez uniquement lettres, chiffres, points, tirets et underscores).', __FILE__));
        }

        if ($nodeName !== '') {
            config::save('node_name', $nodeName, __CLASS__);
            self::execCtl(array('join', $invite, $nodeName));
        } else {
            self::execCtl(array('join', $invite));
        }

        // Ne jamais conserver le jeton d'invitation à usage unique en base après l'enrôlement
        config::remove('invite_token', __CLASS__);

        self::applyConfiguredNetworkOptions();
        $telemetry = self::refreshMeshTelemetry();

        return array(
            'message' => __('Nœud Jeedom enrôlé avec succès dans le maillage MVM.', __FILE__),
            'telemetry' => $telemetry,
        );
    }

    /**
     * Applique la configuration Jeedom pour les DNS partagés et le nœud de sortie.
     */
    public static function applyConfiguredNetworkOptions(?bool $useSharedDns = null, ?string $exitNode = null): void {
        if ($useSharedDns === null) {
            $useSharedDns = ((string) config::byKey('use_shared_dns', __CLASS__, '0') === '1');
        } else {
            config::save('use_shared_dns', $useSharedDns ? '1' : '0', __CLASS__);
        }

        if ($exitNode === null) {
            $exitNode = trim((string) config::byKey('exit_node', __CLASS__, ''));
        } else {
            $exitNode = trim($exitNode);
            config::save('exit_node', $exitNode, __CLASS__);
        }

        if ($exitNode !== '' && !self::isValidExitTarget($exitNode)) {
            throw new InvalidArgumentException(__('Cible de nœud de sortie invalide.', __FILE__));
        }

        self::execCtl(array('dns-shared', $useSharedDns ? 'on' : 'off'));

        if ($exitNode === '') {
            self::execCtl(array('exit-off'));
        } else {
            self::execCtl(array('exit-use', $exitNode));
        }
    }

    /*     * *********************** Équipements & Commandes ******************** */

    /**
     * Crée ou récupère l'équipement principal représentant le nœud local Jeedom.
     */
    public static function ensureLocalNodeEqLogic(): mvm {
        /** @var mvm|null $eqLogic */
        $eqLogic = self::byLogicalId(self::LOCAL_LOGICAL_ID, __CLASS__);
        if (!is_object($eqLogic)) {
            $eqLogic = new self();
            $eqLogic->setEqType_name(__CLASS__);
            $eqLogic->setLogicalId(self::LOCAL_LOGICAL_ID);
            $eqLogic->setName(__('Nœud local MVM (Jeedom)', __FILE__));
            $eqLogic->setIsEnable(1);
            $eqLogic->setIsVisible(1);
            $eqLogic->setConfiguration('role', 'local');
            $eqLogic->save();
        } elseif ($eqLogic->getConfiguration('role', '') !== 'local') {
            $eqLogic->setConfiguration('role', 'local');
            $eqLogic->save();
        }
        return $eqLogic;
    }

    /**
     * Garantit la présence de toutes les commandes Jeedom de l'équipement local.
     */
    public static function ensureLocalNodeCommands(eqLogic $eqLogic): void {
        $definitions = array(
            array('id' => 'connected',    'name' => __('Connecté', __FILE__),          'type' => 'info',   'subType' => 'binary',  'order' => 1,  'isVisible' => 1, 'isHistorized' => 1),
            array('id' => 'state',        'name' => __('État du démon', __FILE__),     'type' => 'info',   'subType' => 'string',  'order' => 2,  'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'mesh_ip',      'name' => __('IP Mesh', __FILE__),           'type' => 'info',   'subType' => 'string',  'order' => 3,  'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'mesh_name',    'name' => __('Nom du Mesh', __FILE__),       'type' => 'info',   'subType' => 'string',  'order' => 4,  'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'peers_online', 'name' => __('Pairs en ligne', __FILE__),    'type' => 'info',   'subType' => 'numeric', 'order' => 5,  'isVisible' => 1, 'isHistorized' => 1),
            array('id' => 'peers_total',  'name' => __('Pairs total', __FILE__),       'type' => 'info',   'subType' => 'numeric', 'order' => 6,  'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'min_rtt_ms',   'name' => __('Latence RTT min', __FILE__),   'type' => 'info',   'subType' => 'numeric', 'order' => 7,  'isVisible' => 1, 'isHistorized' => 1, 'unite' => 'ms'),
            array('id' => 'up',           'name' => __('Activer le tunnel', __FILE__), 'type' => 'action', 'subType' => 'other',   'order' => 8,  'isVisible' => 1),
            array('id' => 'down',         'name' => __('Couper le tunnel', __FILE__),  'type' => 'action', 'subType' => 'other',   'order' => 9,  'isVisible' => 1),
            array('id' => 'exit_off',     'name' => __('Sortie directe', __FILE__),    'type' => 'action', 'subType' => 'other',   'order' => 10, 'isVisible' => 1),
            array('id' => 'refresh',      'name' => __('Rafraîchir', __FILE__),        'type' => 'action', 'subType' => 'other',   'order' => 11, 'isVisible' => 1),
        );

        self::syncCommandDefinitions($eqLogic, $definitions);
    }

    /**
     * Garantit la présence des commandes d'un équipement pair du mesh.
     */
    public static function ensurePeerCommands(eqLogic $eqLogic): void {
        $definitions = array(
            array('id' => 'online',    'name' => __('En ligne', __FILE__),               'type' => 'info',   'subType' => 'binary',  'order' => 1, 'isVisible' => 1, 'isHistorized' => 1),
            array('id' => 'mesh_ip',   'name' => __('IP Mesh', __FILE__),                'type' => 'info',   'subType' => 'string',  'order' => 2, 'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'rtt_ms',    'name' => __('Latence RTT', __FILE__),            'type' => 'info',   'subType' => 'numeric', 'order' => 3, 'isVisible' => 1, 'isHistorized' => 1, 'unite' => 'ms'),
            array('id' => 'path',      'name' => __('Chemin réseau', __FILE__),          'type' => 'info',   'subType' => 'string',  'order' => 4, 'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'pq_active', 'name' => __('Post-quantique ML-KEM', __FILE__),  'type' => 'info',   'subType' => 'binary',  'order' => 5, 'isVisible' => 1, 'isHistorized' => 0),
            array('id' => 'refresh',   'name' => __('Rafraîchir', __FILE__),             'type' => 'action', 'subType' => 'other',   'order' => 6, 'isVisible' => 1),
        );

        self::syncCommandDefinitions($eqLogic, $definitions);
    }

    /**
     * @param array<int, array<string, mixed>> $definitions
     */
    private static function syncCommandDefinitions(eqLogic $eqLogic, array $definitions): void {
        foreach ($definitions as $def) {
            $cmd = $eqLogic->getCmd(null, $def['id']);
            if (!is_object($cmd)) {
                $cmd = new mvmCmd();
                $cmd->setEqLogic_id($eqLogic->getId());
                $cmd->setLogicalId($def['id']);
                $cmd->setName($def['name']);
                $cmd->setIsVisible($def['isVisible']);
                if (isset($def['isHistorized'])) {
                    $cmd->setIsHistorized($def['isHistorized']);
                }
            }
            $cmd->setType($def['type']);
            $cmd->setSubType($def['subType']);
            $cmd->setOrder($def['order']);
            if (isset($def['unite'])) {
                $cmd->setUnite($def['unite']);
            }
            $cmd->save();
        }
    }

    /**
     * Interroge `rust-mesh`, met à jour les commandes du nœud local et, si activé, des équipements pairs.
     *
     * @return array<string, mixed>
     */
    public static function refreshMeshTelemetry(): array {
        $ds = null;
        try {
            $ds = self::fetchDaemonStatus();
        } catch (Throwable $e) {
            log::add(__CLASS__, 'warning', 'Lecture du statut rust-mesh impossible : ' . $e->getMessage());
        }

        $telemetry = self::extractTelemetry($ds);
        $localEq = self::ensureLocalNodeEqLogic();
        self::ensureLocalNodeCommands($localEq);

        if ($localEq->getIsEnable()) {
            $localEq->checkAndUpdateCmd('connected', $telemetry['connected']);
            $localEq->checkAndUpdateCmd('state', $telemetry['state']);
            $localEq->checkAndUpdateCmd('mesh_ip', $telemetry['mesh_ip']);
            $localEq->checkAndUpdateCmd('mesh_name', $telemetry['mesh_name']);
            $localEq->checkAndUpdateCmd('peers_online', $telemetry['peers_online']);
            $localEq->checkAndUpdateCmd('peers_total', $telemetry['peers_total']);
            $localEq->checkAndUpdateCmd('min_rtt_ms', $telemetry['min_rtt_ms']);
        }

        $autoCreatePeers = ((string) config::byKey('auto_create_peers', __CLASS__, '0') === '1');
        foreach ($telemetry['peers'] as $peer) {
            $cleanId = preg_replace('/[^a-fA-F0-9]/', '', (string) $peer['node_id']);
            if ($cleanId === '') {
                continue;
            }
            $logicalId = 'peer_' . substr(strtolower($cleanId), 0, 32);
            $peerEq = self::byLogicalId($logicalId, __CLASS__);

            if (!is_object($peerEq) && $autoCreatePeers) {
                $peerEq = new self();
                $peerEq->setEqType_name(__CLASS__);
                $peerEq->setLogicalId($logicalId);
                $peerEq->setName('MVM Pair - ' . $peer['name']);
                $peerEq->setIsEnable(1);
                $peerEq->setIsVisible(1);
                $peerEq->setConfiguration('role', 'peer');
                $peerEq->setConfiguration('node_id', $peer['node_id']);
                $peerEq->setConfiguration('peer_name', $peer['name']);
                $peerEq->save();
                self::ensurePeerCommands($peerEq);
            }

            if (is_object($peerEq) && $peerEq->getIsEnable()) {
                self::ensurePeerCommands($peerEq);
                $peerEq->checkAndUpdateCmd('online', $peer['online']);
                $peerEq->checkAndUpdateCmd('mesh_ip', $peer['mesh_ip']);
                $peerEq->checkAndUpdateCmd('rtt_ms', $peer['rtt_ms']);
                $peerEq->checkAndUpdateCmd('path', $peer['path']);
                $peerEq->checkAndUpdateCmd('pq_active', $peer['pq_active']);
            }
        }

        return $telemetry;
    }

    public function postSave() {
        if ($this->getLogicalId() === self::LOCAL_LOGICAL_ID || $this->getConfiguration('role', '') === 'local') {
            self::ensureLocalNodeCommands($this);
        } elseif ($this->getConfiguration('role', '') === 'peer') {
            self::ensurePeerCommands($this);
        }
    }
}

class mvmCmd extends cmd {
    /**
     * Exécution des commandes action Jeedom (`up`, `down`, `exit_off`, `refresh`).
     *
     * @param array<string, mixed> $_options
     */
    public function execute($_options = array()) {
        if ($this->getType() !== 'action') {
            return null;
        }

        switch ($this->getLogicalId()) {
            case 'up':
                mvm::execCtl(array('up'));
                mvm::refreshMeshTelemetry();
                break;

            case 'down':
                mvm::execCtl(array('down'));
                mvm::refreshMeshTelemetry();
                break;

            case 'exit_off':
                config::save('exit_node', '', 'mvm');
                mvm::execCtl(array('exit-off'));
                mvm::refreshMeshTelemetry();
                break;

            case 'refresh':
                mvm::refreshMeshTelemetry();
                break;

            default:
                throw new InvalidArgumentException('Commande MVM inconnue : ' . $this->getLogicalId());
        }

        return true;
    }
}
