# Politique de sécurité et divulgation coordonnée (CVD — CRA)

## Signaler une vulnérabilité

Si vous découvrez une faille de sécurité dans **rust-mesh** (clients, démon, protocole, Tour de Contrôle ou site `vpn.mortier.live`), merci de nous la signaler de manière responsable avant toute publication publique :

- **Contact sécurité** : `security@mortier.live`
- **Fichier RFC 9116** : `https://vpn.mortier.live/.well-known/security.txt`

## Engagements de traitement (Cyber Resilience Act — UE 2024/2847)

- **Accusé de réception** : sous 48 heures ouvrées.
- **Vulnérabilité activement exploitée ou incident grave** : alerte précoce sous **24 h**, notification sous **72 h** et rapport final sous **14 jours** auprès du CERT-FR / ENISA (Single Reporting Platform).
- **Correctifs et durée de support** : maintien en condition de sécurité garanti pendant **5 ans** à compter de la mise sur le marché de chaque version majeure, avec diffusion automatisée des alertes via le canal SSE de la Tour de Contrôle.
- **SBOM** : un inventaire logiciel **CycloneDX 1.5** (`*-sbom.cdx.json`) est généré automatiquement à chaque release `vX.Y.Z` et conservé pendant 10 ans.
