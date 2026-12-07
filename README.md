# KANIS VPN ✅ — application VPN Android (Kotlin, sing-box/libbox)

> **État : phase 1 livrée (moteur VPN + import + interface + backend SQL).**
> Ce projet **n'a pas encore été compilé** : le premier build GitHub Actions est la vraie première vérification.
> Voir « Ce qui est fait / pas fait » et « Tests » ci-dessous. Rien n'est simulé.

## 1. Compiler l'APK depuis votre téléphone (sans Android Studio)

1. Créez un dépôt GitHub (privé conseillé) et envoyez-y **le contenu** de ce dossier (le fichier `settings.gradle.kts` doit être à la racine du dépôt). Depuis le site GitHub sur téléphone : *Add file → Upload files*, ou décompressez le ZIP avec un gestionnaire de fichiers.
2. Onglet **Actions** → workflow **Build KANIS VPN** → **Run workflow** (il se lance aussi à chaque envoi sur `main`).
3. Le workflow : installe NDK/Go, **construit `libbox.aar` depuis le code source officiel de sing-box** (version fixée dans `SING_BOX_VERSION`), lance les tests unitaires, compile l'APK.
4. En fin de build : *Artifacts* → **KANIS-VPN-apk** (APK de débogage, installable) et **rapport-tests**.
5. Si le build échoue : ouvrez l'étape en rouge, copiez les ~30 dernières lignes d'erreur et envoyez-les moi. Le premier build échoue souvent sur un détail d'API libbox (voir « Points à surveiller »).

Premier build ≈ 15–25 min (construction de libbox) ; les suivants sont plus courts (libbox est mis en cache).

## 2. Protocoles : ce qui est réellement pris en charge

| Format importé | Prise en charge |
|---|---|
| `vless://` (TCP, WS, gRPC, HTTP/h2, HTTPUpgrade, TLS, Reality, flow vision) | Oui |
| `vmess://` (base64 v2rayN : TCP, WS, gRPC, h2, TLS) | Oui |
| `trojan://` (TLS, WS, gRPC) | Oui |
| `ss://` (SIP002 et ancien format ; AES-GCM, ChaCha20-Poly1305, 2022-blake3) | Oui |
| `ssh://utilisateur:motdepasse@hote:port` | Oui (outbound SSH de sing-box) |
| JSON sing-box (un outbound, une liste, ou une config complète : seuls les outbounds sont repris) | Oui |
| JSON Xray (outbounds vless/vmess/trojan/shadowsocks) | Converti vers sing-box |
| Abonnement base64 / plusieurs liens (un par ligne) | Oui |

**Non pris en charge (refusé avec un message clair, jamais ignoré en silence) :**
- **SSH sur TLS/SSL, SSH + payload HTTP, SSH + SNI/WebSocket de type « HTTP Custom / Injector »** : l'outbound SSH de sing-box ne sait pas s'encapsuler dans TLS/WebSocket ni injecter un payload. Ces fichiers propriétaires (.hc, .ehi, .nm…) ne sont pas importables.
- Moteur **Xray-core** lui-même : seul sing-box est embarqué. Les formats Xray sont lus et convertis, mais les transports propres à Xray (xhttp/splithttp, mKCP, QUIC) sont refusés.
- Plugins Shadowsocks (v2ray-plugin, obfs), VLESS « encryption » post-quantique, obfuscation TCP `headerType=http`.

## 3. Ce qui est fait / pas fait

**Fait (code écrit, non compilé) :** tunnel `VpnService` + sing-box ; connexion/déconnexion réelles avec erreur réelle affichée ; import fichier / collé / JSON ; validation ; modification, suppression, export (verrouillable) ; stockage chiffré (Keystore) des configurations ; masquage des secrets dans journaux et erreurs ; écran principal (état, serveur, protocole, IP publique, débit ↓↑, durée, rafraîchir) ; 6 thèmes + FR/EN mémorisés ; vérification de mise à jour réelle ; écran de démarrage ; workflow GitHub ; **backend Supabase complet** (`supabase/migrations/001_kanis_vpn.sql` : tables, RLS, fonctions serveur pour codes, expiration, revendeurs, cadeaux uniques, historique, audit).

**Pas encore fait (phases suivantes) :** l'application **ne se connecte pas encore à Supabase** — donc pas encore de création de compte, espaces revendeur/administrateur, codes d'activation, abonnement/expiration affichés, historique, cadeau, annonces, WhatsApp dans l'interface. Les règles côté serveur existent déjà dans le SQL. Le « Débit » affiché est le débit réseau réel du processus (inclut le surcoût du tunnel), pas un compteur interne de sing-box. La mise à jour affiche une fenêtre dans l'appli (pas de notification système).

## 4. Backend Supabase (pour la phase 2)

1. supabase.com → New project. 2. *SQL Editor* → collez et exécutez `supabase/migrations/001_kanis_vpn.sql`. 3. Créez votre compte, puis exécutez la ligne `update public.profiles set role='admin' …` en bas du fichier avec votre UUID (*Authentication → Users*). 4. L'application n'utilisera que l'URL du projet et la clé **anon** (publique, protégée par RLS) — **jamais** la clé `service_role`.

## 5. Mises à jour

Créez dans votre dépôt un fichier `version.json` (modèle : `.github/version.example.json`), puis dans GitHub : *Settings → Secrets and variables → Actions → Variables* → variable `UPDATE_URL` = `https://raw.githubusercontent.com/VOTRE-COMPTE/VOTRE-DEPOT/main/version.json`. Sans cette variable, le bouton indique honnêtement « source non configurée ».

## 6. Points à surveiller au premier build

- `SING_BOX_VERSION` (workflow) : si le tag n'existe pas, choisissez un tag `v1.11.x` existant. Le code Kotlin (`KanisVpnService.kt`) est écrit pour l'API libbox 1.11 (`Libbox.setup(SetupOptions)`, `PlatformInterface`) ; une signature différente donnera une erreur de compilation précise à corriger.
- L'APK est signé avec la clé de débogage. Pour une publication, il faudra une clé de signature de release.

## 7. Tests

Voir `docs/TESTS.md` pour la liste de ce qui a été exécuté dans l'environnement de livraison et de ce qui reste à exécuter par GitHub Actions ou sur téléphone.
