# Petite PKI interne pour le homelab

> **Proposition, révisée le 25/11/2026.** Rien n'est déployé. Suite : tâche L5 de [SUIVI-AVANCEMENT.md](../../SUIVI-AVANCEMENT.md) ; contexte dans l'ADR infra-0039. Voir la section « Révision » en fin de note : les certificats HTTPS vus par les navigateurs restent publics.

## Objectif

Mettre en place une infrastructure de clés publiques simple, autonome et maintenable pour :

- sécuriser les services internes en TLS ;
- automatiser l'émission et le renouvellement des certificats ;
- authentifier les équipements et futurs nœuds du mesh en mTLS ;
- éviter la manipulation manuelle de certificats longue durée ;
- conserver une séparation claire entre l'identité humaine, gérée par Keycloak, et l'identité cryptographique des machines.

## Solution retenue

Utiliser **Smallstep `step-ca`** comme autorité de certification interne.

`step-ca` fournit notamment :

- une autorité de certification X.509 ;
- un serveur ACME compatible avec Traefik, cert-manager et les clients ACME standards ;
- l'émission de certificats courts et leur renouvellement automatique ;
- l'authentification mTLS des services et des équipements ;
- une intégration OIDC possible avec Keycloak ;
- la possibilité d'ajouter ultérieurement une autorité SSH.

## Architecture proposée

```mermaid
flowchart TB
    ROOT[Root CA hors ligne]
    SERVICES[Intermediate CA Services]
    DEVICES[Intermediate CA Devices]

    ROOT --> SERVICES
    ROOT --> DEVICES

    SERVICES --> ACME[ACME]
    ACME --> TRAEFIK[Traefik]
    ACME --> K8S[Kubernetes / cert-manager]
    ACME --> INTERNAL[Services internes]

    DEVICES --> MTLS[mTLS]
    MTLS --> MESH[Nœuds du mesh]
    MTLS --> IOT[Équipements et IoT]
```

## Principes de sécurité

### Root CA hors ligne

La Root CA constitue l'ancre de confiance du homelab.

- Sa clé privée ne doit pas être présente sur le serveur `step-ca`.
- Elle ne sert qu'à signer ou renouveler les autorités intermédiaires.
- Sa clé doit être conservée sur un support chiffré hors ligne, avec au moins une sauvegarde séparée.
- Une YubiKey peut être utilisée, mais elle n'est pas indispensable pour un petit homelab.

Durée indicative du certificat Root : **10 à 15 ans**.

### Intermediate CA en ligne

Les autorités intermédiaires assurent les opérations courantes d'émission et de renouvellement.

Deux usages sont séparés :

1. **Services CA** : certificats TLS pour Traefik, Kubernetes, Home Assistant, Grafana, NAS et autres services internes.
2. **Devices CA** : certificats mTLS donnant une identité cryptographique aux équipements et aux nœuds du mesh.

Durée indicative des certificats intermédiaires : **3 à 5 ans**.

### Certificats courts

Les certificats finaux doivent être renouvelés automatiquement et rester relativement courts :

| Usage | Durée indicative |
|---|---:|
| Service TLS interne | 24 heures à 30 jours |
| Équipement ou nœud mTLS | 24 heures à 7 jours |
| Utilisateur ou administrateur | 8 à 24 heures |
| Certificat SSH éventuel | Quelques heures |

Cette approche réduit l'importance de la révocation : un certificat compromis expire rapidement et son renouvellement peut être bloqué.

## Intégration ACME

L'autorité **Services CA** expose un endpoint ACME interne.

Les certificats peuvent ainsi être demandés et renouvelés automatiquement par :

- Traefik ;
- cert-manager dans Kubernetes ;
- les services compatibles ACME ;
- le client `step` pour les besoins spécifiques.

Le DNS et les mécanismes de validation ACME doivent être correctement sécurisés, car une compromission du contrôle DNS ou réseau pourrait permettre une émission frauduleuse.

## Identité des nœuds du mesh

Chaque nœud reçoit :

- une clé privée générée localement ;
- un identifiant unique de device ;
- un certificat signé par la **Devices CA** ;
- éventuellement un SAN URI de type `homelab://devices/<device-id>`.

Exemple de parcours d'enrôlement :

```mermaid
sequenceDiagram
    participant D as Device
    participant B as Service de bootstrap
    participant K as Keycloak
    participant C as step-ca

    D->>B: Demande d'enrôlement
    B->>K: Authentification par QR, OTP ou OIDC
    K-->>B: Identité validée
    D->>D: Génération locale de la clé privée
    D->>C: CSR et preuve d'autorisation
    C-->>D: Certificat mTLS court
    D->>B: Connexion authentifiée par mTLS
```

Keycloak intervient donc lors de l'enrôlement ou de la validation humaine. Les communications ordinaires entre nœuds utilisent ensuite la PKI et le mTLS, sans dépendre de Keycloak pour chaque échange.

## Crypto-agilité et post-quantique

La PKI X.509 peut rester basée sur des algorithmes largement interopérables, par exemple ECDSA P-256 ou P-384.

La crypto-agilité post-quantique doit plutôt être portée par le protocole du mesh :

- X.509 pour l'identité et l'authentification des nœuds ;
- protocole hybride classique/post-quantique pour l'établissement des clés de session ;
- possibilité d'utiliser ultérieurement une combinaison de type X25519 + ML-KEM-768.

Cette séparation permet de faire évoluer le chiffrement du transport sans reconstruire immédiatement toute la PKI.

## Déploiement initial recommandé

1. Installer les outils `step` et `step-ca` sur une machine isolée.
2. Initialiser la Root CA et les Intermediate CA.
3. Exporter puis retirer les secrets de la Root CA de toute machine connectée.
4. Déployer `step-ca` avec uniquement les clés des autorités intermédiaires nécessaires.
5. Publier l'endpoint sous `ca.home.arpa` ou un nom DNS interne équivalent.
6. Activer un provisioner ACME pour les services internes.
7. Distribuer le certificat Root aux postes, serveurs, conteneurs et équipements de confiance.
8. Tester l'émission, le renouvellement et l'expiration d'un premier certificat.
9. Ajouter ensuite le provisioner OIDC Keycloak et l'enrôlement des devices.

## Points d'attention

- Sauvegarder la configuration, les certificats et la base de `step-ca`, mais protéger séparément les clés privées.
- Ne jamais intégrer la clé de la Root CA dans une image Docker, un dépôt Git ou un secret Kubernetes permanent.
- Prévoir une procédure documentée de renouvellement des Intermediate CA.
- Surveiller les échecs de renouvellement avant de réduire fortement la durée des certificats.
- Limiter les noms et usages autorisés par chaque provisioner.
- Ne pas considérer ACME comme une preuve d'identité humaine : ACME prouve principalement le contrôle d'un identifiant ou d'un endpoint.

## Décision

Le socle recommandé est donc :

> **Smallstep `step-ca`, une Root CA hors ligne, une Intermediate CA Services avec ACME et une Intermediate CA Devices pour le mTLS.**

Cette architecture reste légère pour un homelab, tout en fournissant une base suffisamment propre pour Traefik, Kubernetes, les services internes et le futur réseau mesh.

## Révision du 25/11/2026

- **HTTPS des navigateurs : on ne change rien.** `*.priv.example.internal` reste sur Let's Encrypt (DNS-01 par Traefik) et `mesh.mortier.live` / `<uuid>.mortier.live` sur Cloudflare. Un certificat interne n'est valide que si la racine est installée sur chaque appareil, ce qu'on ne veut pas (téléphones d'amis, navigateurs). L'**ACME interne pour Traefik** est donc retiré de la proposition.
- **CA Services** : utile seulement pour des services sans nom public (base de données, Longhorn, IoT) ; facultative.
- **CA Devices** : identité des machines ; elle **ancre la clé de l'autorité du mesh** sur la racine du homelab (chaîne vérifiable par des outils standards). Les certificats des nœuds gardent leur format compact (CBOR + Ed25519).
- **CA SSH** : certificats de quelques heures, délivrés après connexion Keycloak (capacité `ssh` du mesh).
- **Clés privées** : générées sur l'appareil, demande par CSR ; aucune clé privée n'est émise ni conservée par la PKI (pas de séquestre).
- **Keycloak** dit *qui* demande (provisioner OIDC), step-ca signe.
