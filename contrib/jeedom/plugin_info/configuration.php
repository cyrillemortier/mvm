<?php
/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Cyrille Mortier
 */

require_once dirname(__FILE__) . '/../../../core/php/core.inc.php';
include_file('core', 'authentification', 'php');

if (!isConnect('admin')) {
    throw new Exception('{{401 - Accès non autorisé}}');
}
?>
<form class="form-horizontal">
  <fieldset>
    <legend><i class="fas fa-key"></i> {{Enrôlement dans le maillage MVM}}</legend>

    <div class="form-group">
      <label class="col-md-4 control-label">
        {{Jeton ou lien d'invitation}}
        <sup><i class="fas fa-question-circle tooltips" title="{{Jeton rminv1… / rmadmit1… ou URL https://vpn.mortier.live/… généré par mesh invite. Le jeton n'est utilisé qu'au moment de l'enrôlement.}}"></i></sup>
      </label>
      <div class="col-md-6">
        <input type="password" class="configKey form-control" data-l1key="invite_token" autocomplete="new-password" placeholder="rminv1.… ou https://vpn.mortier.live/…" />
      </div>
    </div>

    <div class="form-group">
      <label class="col-md-4 control-label">
        {{Nom du nœud Jeedom}}
        <sup><i class="fas fa-question-circle tooltips" title="{{Nom attribué à cette box Jeedom dans le mesh (caractères autorisés : lettres, chiffres, points, tirets, underscores).}}"></i></sup>
      </label>
      <div class="col-md-4">
        <input type="text" class="configKey form-control" data-l1key="node_name" placeholder="jeedom-maison" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,62}" />
      </div>
      <div class="col-md-2">
        <a class="btn btn-primary" id="bt_mvmEnroll">
          <i class="fas fa-plug"></i> {{Enrôler ce nœud}}
        </a>
      </div>
    </div>

    <legend><i class="fas fa-network-wired"></i> {{Routage, DNS & équipements pairs}}</legend>

    <div class="form-group">
      <label class="col-md-4 control-label">
        {{Utiliser les DNS partagés du mesh}}
        <sup><i class="fas fa-question-circle tooltips" title="{{Active mesh dns shared on pour résoudre les domaines internes annoncés par les pairs disposant du rôle dns.}}"></i></sup>
      </label>
      <div class="col-md-6">
        <input type="checkbox" class="configKey" data-l1key="use_shared_dns" />
      </div>
    </div>

    <div class="form-group">
      <label class="col-md-4 control-label">
        {{Nœud de sortie (Exit Node)}}
        <sup><i class="fas fa-question-circle tooltips" title="{{Vide = sortie Internet directe locale (recommandé pour une box domotique). Indiquez 'auto' ou le nom d'un pair exit pour router le trafic sortant via le mesh.}}"></i></sup>
      </label>
      <div class="col-md-4">
        <input type="text" class="configKey form-control" data-l1key="exit_node" placeholder="{{Vide (direct), auto ou nom du pair exit}}" />
      </div>
      <div class="col-md-2">
        <a class="btn btn-default" id="bt_mvmApplyNetwork">
          <i class="fas fa-sync"></i> {{Appliquer DNS / Sortie}}
        </a>
      </div>
    </div>

    <div class="form-group">
      <label class="col-md-4 control-label">
        {{Créer automatiquement les équipements pairs}}
        <sup><i class="fas fa-question-circle tooltips" title="{{Crée et met à jour automatiquement un équipement Jeedom pour chaque pair découvert dans le mesh (en ligne, IP mesh, RTT, mode direct/relais, post-quantique ML-KEM-768).}}"></i></sup>
      </label>
      <div class="col-md-6">
        <input type="checkbox" class="configKey" data-l1key="auto_create_peers" />
      </div>
    </div>
  </fieldset>
</form>

<script>
(function () {
  var enrollBtn = document.getElementById('bt_mvmEnroll');
  if (enrollBtn) {
    enrollBtn.addEventListener('click', function () {
      var tokenEl = document.querySelector('.configKey[data-l1key="invite_token"]');
      var nameEl = document.querySelector('.configKey[data-l1key="node_name"]');
      var invite = tokenEl ? tokenEl.value.trim() : '';
      var nodeName = nameEl ? nameEl.value.trim() : '';

      if (!invite) {
        jeedomUtils.showAlert({
          message: '{{Veuillez saisir un jeton ou une URL d\'invitation valide avant de lancer l\'enrôlement.}}',
          level: 'warning'
        });
        return;
      }

      domUtils.ajax({
        type: 'POST',
        url: 'plugins/mvm/core/ajax/mvm.ajax.php',
        data: {
          action: 'join',
          invite_token: invite,
          node_name: nodeName
        },
        dataType: 'json',
        global: true,
        error: function (request, status, error) {
          handleAjaxError(request, status, error);
        },
        success: function (data) {
          if (data.state !== 'ok') {
            jeedomUtils.showAlert({ message: data.result, level: 'danger' });
            return;
          }
          if (tokenEl) {
            tokenEl.value = '';
          }
          jeedomUtils.showAlert({
            message: data.result && data.result.message
              ? data.result.message
              : '{{Enrôlement effectué avec succès. Le jeton à usage unique a été effacé du formulaire.}}',
            level: 'success'
          });
        }
      });
    });
  }

  var applyBtn = document.getElementById('bt_mvmApplyNetwork');
  if (applyBtn) {
    applyBtn.addEventListener('click', function () {
      var dnsEl = document.querySelector('.configKey[data-l1key="use_shared_dns"]');
      var exitEl = document.querySelector('.configKey[data-l1key="exit_node"]');

      domUtils.ajax({
        type: 'POST',
        url: 'plugins/mvm/core/ajax/mvm.ajax.php',
        data: {
          action: 'applyNetworkOptions',
          use_shared_dns: (dnsEl && dnsEl.checked) ? '1' : '0',
          exit_node: exitEl ? exitEl.value.trim() : ''
        },
        dataType: 'json',
        global: true,
        error: function (request, status, error) {
          handleAjaxError(request, status, error);
        },
        success: function (data) {
          if (data.state !== 'ok') {
            jeedomUtils.showAlert({ message: data.result, level: 'danger' });
            return;
          }
          jeedomUtils.showAlert({
            message: '{{Options DNS partagés et nœud de sortie appliquées à chaud au démon rust-mesh.}}',
            level: 'success'
          });
        }
      });
    });
  }
})();
</script>
