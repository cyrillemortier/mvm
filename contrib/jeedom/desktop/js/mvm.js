/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Cyrille Mortier
 */

(function () {
  var syncBtn = document.getElementById('bt_syncMvmMesh');
  if (syncBtn) {
    syncBtn.addEventListener('click', function () {
      domUtils.ajax({
        type: 'POST',
        url: 'plugins/mvm/core/ajax/mvm.ajax.php',
        data: {
          action: 'refresh'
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
            message: '{{Télémétrie du maillage MVM synchronisée avec succès.}}',
            level: 'success'
          });
          jeedomUtils.loadPage('index.php?v=d&m=mvm&p=mvm');
        }
      });
    });
  }
})();

/**
 * Ajoute une ligne de commande Jeedom v4.4 dans #table_cmd.
 */
function addCmdToTable(_cmd) {
  if (!isset(_cmd)) {
    var _cmd = { configuration: {} };
  }
  if (!isset(_cmd.configuration)) {
    _cmd.configuration = {};
  }

  var tr = '<tr class="cmd" data-cmd_id="' + init(_cmd.id) + '">';
  tr += '<td class="hidden-xs">';
  tr += '<span class="cmdAttr" data-l1key="id"></span>';
  tr += '</td>';

  tr += '<td>';
  tr += '<div class="input-group">';
  tr += '<input class="cmdAttr form-control input-sm roundedLeft" data-l1key="name" placeholder="{{Nom de la commande}}">';
  tr += '<span class="input-group-btn"><a class="cmdAction btn btn-sm btn-default" data-l1key="chooseIcon" title="{{Choisir une icône}}"><i class="fas fa-icons"></i></a></span>';
  tr += '<span class="cmdAttr input-group-addon roundedRight" data-l1key="display" data-l2key="icon" style="font-size:19px;padding:0 5px 0 0!important;"></span>';
  tr += '</div>';
  tr += '</td>';

  tr += '<td>';
  tr += '<span class="cmdAttr label label-default" data-l1key="logicalId"></span>';
  tr += '</td>';

  tr += '<td>';
  tr += '<span class="type" type="' + init(_cmd.type) + '">' + jeedom.cmd.availableType() + '</span>';
  tr += '<span class="subType" subType="' + init(_cmd.subType) + '"></span>';
  tr += '</td>';

  tr += '<td>';
  tr += '<label class="checkbox-inline"><input type="checkbox" class="cmdAttr" data-l1key="isVisible" checked/>{{Afficher}}</label> ';
  tr += '<label class="checkbox-inline"><input type="checkbox" class="cmdAttr" data-l1key="isHistorized" checked/>{{Historiser}}</label> ';
  tr += '<div style="margin-top:7px;">';
  tr += '<input class="tooltips cmdAttr form-control input-sm" data-l1key="unite" placeholder="{{Unité}}" title="{{Unité}}" style="width:80px;display:inline-block;">';
  tr += '</div>';
  tr += '</td>';

  tr += '<td>';
  tr += '<span class="cmdAttr" data-l1key="htmlstate"></span>';
  tr += '</td>';

  tr += '<td>';
  if (is_numeric(_cmd.id)) {
    tr += '<a class="btn btn-default btn-xs cmdAction" data-action="configure"><i class="fas fa-cogs"></i></a> ';
    tr += '<a class="btn btn-default btn-xs cmdAction" data-action="test"><i class="fas fa-rss"></i> {{Tester}}</a>';
  }
  tr += '</td>';
  tr += '</tr>';

  var tbody = document.querySelector('#table_cmd tbody');
  if (!tbody) {
    return;
  }
  var newRow = document.createElement('tr');
  tbody.insertAdjacentHTML('beforeend', tr);
  var rows = tbody.querySelectorAll('tr');
  newRow = rows[rows.length - 1];
  newRow.setJeeValues(_cmd, '.cmdAttr');
  jeedom.cmd.changeType(newRow, init(_cmd.subType));
}
