# Contribuer à MVM (Mortier VPN Mesh) / Contributing Guide

Bienvenue sur le dépôt officiel **MVM (`vpn-mesh`)**. Le projet suit un modèle **Open Core & Code 100 % Auditable** :

- Les briques fondamentales (`mesh-core`, `mesh-crypto`, `mesh-ipc`, `mesh-android`, `mesh-tray`, `mesh-winsvc`) et l'ensemble des connecteurs communautaires sous **`contrib/`** sont distribués sous **`Apache-2.0`** ([LICENSE-APACHE](LICENSE-APACHE)).
- Les modules Entreprise, le démon complet et la tour de contrôle sont publiés en **Source-Available** ([LICENSE-ENTERPRISE](LICENSE-ENTERPRISE)) pour permettre l'audit de sécurité intégral, la compilation locale et les Pull Requests de correction.

---

## 1. Signaler une vulnérabilité de sécurité

**N'ouvrez jamais d'Issue publique pour une faille de sécurité.** Suivez la procédure de divulgation coordonnée décrite dans [SECURITY.md](SECURITY.md) (`security@mortier.live` / `/.well-known/security.txt`).

---

## 2. Prérequis et vérifications locales avant Pull Request

Le workspace Rust utilise **Rust Edition 2024** (`rust-mesh/Cargo.toml`). Avant de soumettre une Pull Request, vérifiez systématiquement :

```bash
cd rust-mesh

# 1. Cohérence du graphe Cargo et des licences SPDX
cargo metadata --format-version 1 --locked >/dev/null

# 2. Analyse statique stricte sans aucun avertissement
cargo clippy --workspace --all-targets -- -D warnings

# 3. Suite de tests unitaires et d'intégration
cargo test --workspace
```

Si votre modification touche le serveur web ou l'expérience du site (`site/`) :

```bash
node --check site/theme.js
(cd site/server && go test -count=1 ./...)
```

---

## 3. Créer un connecteur communautaire dans `contrib/`

Le répertoire [`contrib/`](contrib/README.md) (100 % `Apache-2.0`) accueille les intégrations domotiques, routeurs et systèmes embarqués sans toucher au cœur cryptographique ni aux clés privées du démon :

1. Créez un sous-dossier dédié `contrib/<cible>/` contenant un `README.md` précis (architecture, prérequis système, modèle de permissions, commandes d'installation et de vérification).
2. Appuyez-vous exclusivement sur :
   - le socket IPC local scopé `/run/rust-mesh/meshd.sock` (ou `MESH_SOCKET`, protocole JSON ligne par ligne documenté dans `rust-mesh/crates/mesh-ipc`), avec le principe du moindre privilège (`status:read` pour la télémétrie, sans accès à `/var/lib/rust-mesh/` ni aux clés privées WireGuard/Ed25519) ;
   - ou la CLI officielle `mesh` (`mesh status --json`, `mesh exit use <node>`).
3. Vérifiez le respect de [TRADEMARK.md](TRADEMARK.md) pour le nommage des paquets tiers (*« Plug-in communautaire pour MVM »*).

---

## 4. Soumettre une Pull Request

1. Créez une branche dédiée depuis `main` avec un périmètre ciblé et lisible.
2. Rédigez des messages de commit clairs et préfixés (`feat:`, `fix:`, `docs:`, `chore:`).
3. Vérifiez qu'**aucun secret, jeton ou clé privée** n'est présent dans le diff.
4. Dans la description de votre Pull Request :
   - expliquez le besoin ou le bug corrigé ainsi que le protocole de test effectué ;
   - confirmez votre acceptation du [CLA.md](CLA.md) en incluant la ligne :
     `CLA-Accepted: v1.0 (j'accepte les termes de CLA.md / I agree to CLA.md)`.
