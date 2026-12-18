<?php
/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Cyrille Mortier
 */

if (!isConnect('admin')) {
    throw new Exception('{{401 - Accès non autorisé}}');
}

$plugin = plugin::byId('mvm');
sendVarToJS('eqType', $plugin->getId());
$eqLogics = eqLogic::byType($plugin->getId());
?>

<div class="row row-overflow">
  <!-- Vue Vignettes (Jeedom v4.4) -->
  <div class="col-xs-12 eqLogicThumbnailDisplay">
    <legend><i class="fas fa-cog"></i> {{Gestion}}</legend>
    <div class="eqLogicThumbnailContainer">
      <div class="cursor eqLogicAction logoSecondary" id="bt_syncMvmMesh">
        <i class="fas fa-sync"></i>
        <br>
        <span>{{Synchroniser le mesh}}</span>
      </div>
      <div class="cursor eqLogicAction logoSecondary" data-action="gotoPluginConf">
        <i class="fas fa-wrench"></i>
        <br>
        <span>{{Configuration}}</span>
      </div>
    </div>

    <legend><i class="fas fa-project-diagram"></i> {{Nœud local & pairs MVM}}</legend>
    <?php if (count($eqLogics) === 0) { ?>
      <br><div class="text-center" style="font-size:1.2em;font-weight:bold;">{{Aucun équipement MVM trouvé. Cliquez sur « Synchroniser le mesh » ou ouvrez la Configuration.}}</div>
    <?php } else { ?>
      <div class="input-group" style="margin:5px;">
        <input class="form-control roundedLeft" placeholder="{{Rechercher}}" id="in_searchEqlogic">
        <div class="input-group-btn">
          <a id="bt_resetSearch" class="btn" style="width:30px"><i class="fas fa-times"></i></a>
          <a class="btn roundedRight hidden" id="bt_pluginDisplayAsTable" data-coreSupport="1" data-state="0"><i class="fas fa-grip-lines"></i></a>
        </div>
      </div>
      <div class="eqLogicThumbnailContainer">
        <?php
        foreach ($eqLogics as $eqLogic) {
            $opacity = ($eqLogic->getIsEnable()) ? '' : 'disableCard';
            echo '<div class="eqLogicDisplayCard cursor ' . $opacity . '" data-eqLogic_id="' . $eqLogic->getId() . '">';
            echo '<img src="' . $eqLogic->getImage() . '"/>';
            echo '<br>';
            echo '<span class="name">' . $eqLogic->getHumanName(true, true) . '</span>';
            echo '<span class="hiddenAsCard displayTableRight hidden">';
            echo ($eqLogic->getConfiguration('role', '') === 'local')
                ? '<span class="label label-info">{{Nœud local}}</span> '
                : '<span class="label label-default">{{Pair mesh}}</span> ';
            echo ($eqLogic->getIsVisible() == 1) ? '<i class="fas fa-eye" title="{{Équipement visible}}"></i>' : '<i class="fas fa-eye-slash" title="{{Équipement non visible}}"></i>';
            echo '</span>';
            echo '</div>';
        }
        ?>
      </div>
    <?php } ?>
  </div>

  <!-- Vue Édition Équipement & Commandes -->
  <div class="col-xs-12 eqLogic" style="display: none;">
    <div class="input-group pull-right" style="display:inline-flex;">
      <span class="input-group-btn">
        <a class="btn btn-sm btn-default eqLogicAction roundedLeft" data-action="configure"><i class="fas fa-cogs"></i><span class="hidden-xs"> {{Configuration avancée}}</span></a>
        <a class="btn btn-sm btn-success eqLogicAction" data-action="save"><i class="fas fa-check-circle"></i> {{Sauvegarder}}</a>
        <a class="btn btn-sm btn-danger eqLogicAction roundedRight" data-action="remove"><i class="fas fa-minus-circle"></i> {{Supprimer}}</a>
      </span>
    </div>

    <ul class="nav nav-tabs" role="tablist">
      <li role="presentation"><a href="#" class="eqLogicAction" aria-controls="home" role="tab" data-toggle="tab" data-action="returnToThumbnailDisplay"><i class="fas fa-arrow-circle-left"></i></a></li>
      <li role="presentation" class="active"><a href="#eqlogictab" aria-controls="home" role="tab" data-toggle="tab"><i class="fas fa-tachometer-alt"></i> {{Équipement}}</a></li>
      <li role="presentation"><a href="#commandtab" aria-controls="profile" role="tab" data-toggle="tab"><i class="fas fa-list"></i> {{Commandes}}</a></li>
    </ul>

    <div class="tab-content">
      <!-- Onglet Équipement -->
      <div role="tabpanel" class="tab-pane active" id="eqlogictab">
        <form class="form-horizontal">
          <fieldset>
            <div class="col-lg-6">
              <legend><i class="fas fa-wrench"></i> {{Paramètres généraux}}</legend>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Nom de l'équipement}}</label>
                <div class="col-sm-6">
                  <input type="text" class="eqLogicAttr form-control" data-l1key="id" style="display:none;">
                  <input type="text" class="eqLogicAttr form-control" data-l1key="name" placeholder="{{Nom de l'équipement}}">
                </div>
              </div>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Objet parent}}</label>
                <div class="col-sm-6">
                  <select id="sel_object" class="eqLogicAttr form-control" data-l1key="object_id">
                    <option value="">{{Aucun}}</option>
                    <?php
                    $options = '';
                    foreach ((jeeObject::buildTree(null, false)) as $object) {
                        $options .= '<option value="' . $object->getId() . '">' . str_repeat('&nbsp;&nbsp;', $object->getConfiguration('parentNumber')) . $object->getName() . '</option>';
                    }
                    echo $options;
                    ?>
                  </select>
                </div>
              </div>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Catégorie}}</label>
                <div class="col-sm-6">
                  <?php
                  foreach (jeedom::getConfiguration('eqLogic:category') as $key => $value) {
                      echo '<label class="checkbox-inline">';
                      echo '<input type="checkbox" class="eqLogicAttr" data-l1key="category" data-l2key="' . $key . '" >' . $value['name'];
                      echo '</label>';
                  }
                  ?>
                </div>
              </div>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Options}}</label>
                <div class="col-sm-6">
                  <label class="checkbox-inline"><input type="checkbox" class="eqLogicAttr" data-l1key="isEnable" checked>{{Activer}}</label>
                  <label class="checkbox-inline"><input type="checkbox" class="eqLogicAttr" data-l1key="isVisible" checked>{{Visible}}</label>
                </div>
              </div>
            </div>

            <div class="col-lg-6">
              <legend><i class="fas fa-shield-alt"></i> {{Informations MVM (rust-mesh)}}</legend>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Rôle dans le plugin}}</label>
                <div class="col-sm-6">
                  <span class="eqLogicAttr label label-primary" data-l1key="configuration" data-l2key="role"></span>
                </div>
              </div>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Identifiant logique}}</label>
                <div class="col-sm-6">
                  <span class="eqLogicAttr label label-default" data-l1key="logicalId"></span>
                </div>
              </div>
              <div class="form-group">
                <label class="col-sm-4 control-label">{{Node ID (Ed25519)}}</label>
                <div class="col-sm-6">
                  <span class="eqLogicAttr" data-l1key="configuration" data-l2key="node_id" style="word-break:break-all;font-family:monospace;"></span>
                </div>
              </div>
            </div>
          </fieldset>
        </form>
      </div>

      <!-- Onglet Commandes -->
      <div role="tabpanel" class="tab-pane" id="commandtab">
        <br>
        <div class="table-responsive">
          <table id="table_cmd" class="table table-bordered table-condensed">
            <thead>
              <tr>
                <th class="hidden-xs" style="min-width:50px;width:70px;">ID</th>
                <th style="min-width:200px;width:300px;">{{Nom}}</th>
                <th style="width:140px;">{{Identifiant}}</th>
                <th style="width:130px;">{{Type}}</th>
                <th style="min-width:220px;">{{Options}}</th>
                <th>{{État}}</th>
                <th style="min-width:80px;width:140px;">{{Actions}}</th>
              </tr>
            </thead>
            <tbody>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</div>

<?php include_file('desktop', 'mvm', 'js', 'mvm'); ?>
<?php include_file('core', 'plugin.template', 'js'); ?>
