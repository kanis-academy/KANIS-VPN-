# Tests — état réel

## Exécutés dans l'environnement de livraison (sans Internet, sans Kotlin ni Android SDK)
- Les 8 fichiers XML de ressources/manifeste sont bien formés.
- Le workflow GitHub Actions est du YAML valide.
- Les fichiers Kotlin/Gradle ont des accolades, parenthèses et crochets équilibrés (contrôle de forme uniquement).
- Les fichiers de chaînes FR et EN ont exactement les mêmes 53 clés.

## NON exécutés (à faire par GitHub Actions ou sur téléphone)
- Compilation Gradle et du code Kotlin : **jamais compilé**.
- 17 tests unitaires écrits dans `ConfigParserTest.kt` (import, validation, erreurs sans fuite de secret, config sing-box, masquage) : **écrits mais jamais lancés** ; ils s'exécutent à l'étape « Tests unitaires » du workflow.
- Démarrage de l'appli, demande de permission VPN, démarrage/arrêt du moteur, erreurs de connexion réelles, tunnel réel avec un vrai serveur : **à tester sur téléphone**.
- Rôles, codes d'activation, expiration, cadeaux (unicité) : logique écrite en SQL (`001_kanis_vpn.sql`) mais **jamais exécutée** ; l'application n'est pas encore reliée à Supabase.
- Langues et thèmes : code écrit, non vérifié visuellement.
