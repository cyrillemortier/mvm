# Client Android rust-mesh

Application Kotlin (vues classiques, sans Compose) + bibliothèque Rust `mesh-android`
(JNI, `libmesh_android.so`) qui embarque le moteur WireGuard userspace.
L'APK se compile, mais n'a pas été testé sur un appareil.

## Versions

- Android Gradle Plugin 8.7.3, Kotlin 2.0.21, Gradle 8.9+ (wrapper à générer : `gradle wrapper`)
- JDK 17, compileSdk/targetSdk 35, minSdk 26
- `androidx.core:core-ktx:1.15.0`
- `com.google.android.gms:play-services-code-scanner:16.1.0` (scanner de QR code de Google Play Services, sans permission caméra ; seule autre dépendance)

## Compilation

Tout est fait dans Docker (image `docker/android-build.Dockerfile` : Rust, NDK r27, SDK 35, Gradle 8.10) :

```
scripts/build-android.sh
```

Le script construit l'image (en cache), compile `libmesh_android.so` pour arm64-v8a, armeabi-v7a et
x86_64 (`cargo ndk`), puis `gradle assembleDebug`. Résultat : `dist/android/rust-mesh-debug.apk`
(signé avec la clé debug). Caches dans `.cache/android-build/`.

Installation sur un téléphone (débogage USB activé) :

```
adb install -r dist/android/rust-mesh-debug.apk
```

Sans Docker : `cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release -p mesh-android`
puis `cd android && gradle assembleDebug` (NDK et SDK requis).

## Utilisation

1. Sur une machine du mesh, créer une invitation (`rminv1.…`).
2. Sur le téléphone, ouvrir l'application puis « Rejoindre un réseau » :
   - coller l'invitation, ou
   - la partager vers « Rust Mesh » (partage de texte Android), ou
   - ouvrir un lien `rustmesh://join?invite=rminv1.…`.
   - ouvrir un lien d'enrôlement du portail `https://mesh.mortier.live/j/<code>#ak=<empreinte>` (App Link) ou
     scanner son QR code avec « Scanner un QR code » (scanner Google Play Services ; sans GMS, scanner avec
     l'appareil photo : le lien ouvre l'application). Un lien `http(s)://` passe par `nativeJoinUrl`,
     une invitation `rminv1.` par `nativeJoinInvite`.
   Le nom de l'appareil est pré-rempli avec le modèle du téléphone. Si l'appareil est déjà membre d'un mesh,
   l'application demande confirmation (« Quitter … et rejoindre ? ») : le VPN est arrêté, `cert.toml`,
   `mesh.toml` et `node.toml` sont sauvegardés dans `backup-<horodatage>/` puis retirés (`identity.key` et
   `wireguard.key` sont conservées) ; en cas d'échec de l'adhésion, l'ancienne configuration est restaurée.
3. « Connecter » (autorisation VPN système au premier lancement). L'écran principal affiche l'état,
   le nom du réseau, l'IP du mesh, le nombre de pairs et la liste des pairs (rafraîchie toutes les 2 s).
4. « Déconnecter » dans l'application ou depuis la notification.

Les données (clés, certificat) sont dans `filesDir/rust-mesh`.
L'ancien flux manuel demande/admission (`nativeRequest`/`nativeJoin`) n'est plus dans l'interface
mais reste disponible côté JNI.

## App Links : empreinte du certificat de signature

Pour que `https://mesh.mortier.live/j/…` et `https://mesh.priv.example.internal/j/…` ouvrent l'application sans
sélecteur (`android:autoVerify`), le portail sert `/.well-known/assetlinks.json` avec l'empreinte SHA-256 du
certificat de signature (variable `MESH_ANDROID_CERT_SHA256` côté portail). L'APK debug est signé avec la
clé de `.cache/android-build/home/.android/debug.keystore` (créée au premier build par `scripts/build-android.sh`) :

```
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/.cache/android-build/home/.android:/ks:z" rust-mesh-android-build \
  keytool -list -v -keystore /ks/debug.keystore -storepass android | grep SHA256
```

Empreinte actuelle (clé debug de ce poste de build) :
`22:FD:18:ED:FF:A9:1E:5E:8D:81:B1:B2:D9:F5:E8:FD:BB:C9:E9:20:23:86:79:4F:71:54:2F:1A:2C:BC:20:48`.
Cette clé est propre au poste qui build ; un autre poste (ou la CI) en génère une autre : lister toutes les
empreintes utiles, séparées par des virgules. Android ne vérifie les App Links qu'à l'installation (ou via
`adb shell pm verify-app-links --re-verify com.rustmesh.vpn`).

## Carte du mesh

Les nœuds 0.1.0 n'annoncent pas leurs liens : tant que les autres nœuds ne sont pas mis à jour, la carte ne
montre que les liens de ce nœud. Toucher un nœud met en évidence ses liens et liste les machines auxquelles il
est relié (nom, IP mesh, chemin, RTT, débit pour un lien local) ; ce nœud est sélectionné par défaut.

## Limitations

- Pas de traversée de NAT au-delà de la phase 1 (Hello, hints, perforation simple).
- Les routes de sous-réseaux annoncées par des pairs ne sont pas appliquées dynamiquement
  (`NoRoutes`) : seule la plage d'adresses du mesh est routée à l'établissement ;
  pour de nouvelles routes de pairs il faut ré-établir le VPN (Déconnecter/Connecter).
- Batterie : keepalive WireGuard à 25 s et Hello périodiques ; le service reste au premier plan.
- Pas de reconnexion automatique au changement de réseau (le socket UDP est lié à 0.0.0.0, le roaming
  des pairs est géré par le moteur).
- IPv6 ignoré. Pas de journaux dans logcat (pas d'`android_logger`).
- `nativeRequest` renvoie `ERROR: …` en cas d'échec.
