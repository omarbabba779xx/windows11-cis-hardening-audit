# Rapport d'audit et de durcissement : Windows 11 Enterprise (HARD-WIN11)

| | |
|---|---|
| Périmètre | 1 poste Windows 11 Enterprise Evaluation, VM VirtualBox de laboratoire, hors domaine (groupe de travail) |
| Référentiel | CIS Microsoft Windows 11 Enterprise 24H2 (647 contrôles machine + 13 contrôles utilisateur), mesuré avec HardeningKitty v0.9.4 ; contre-mesure avec la baseline Microsoft 25H2 |
| Période | Lab de durcissement du 05/12 au 16/12/2026 (mesures finales le 16/12/2026) |
| Auteur | Omar (apprenant GRC / audit technique) |
| Statut | Version 3 (ajout de la section utilisateur CIS, de la mesure Microsoft 25H2, de la 2e tentative BitLocker et d'un incident), à relire avant diffusion |

---

## 1. Synthèse

Le poste est passé de **165 à 618 contrôles conformes sur 647** (25,5 % à 95,5 %), soit **+453 contrôles** en 20 lots de durcissement puis un recoupement avec la baseline Microsoft. Le score HardeningKitty est passé de **3,29 à 5,83**.

Les 29 contrôles restants sont **tous décidés et justifiés** : 21 exceptions documentées et 8 limites de la plateforme virtuelle (Device Guard, LSASS verrouillé). Aucun écart n'est resté sans décision.

La partie **utilisateur** du CIS (section 19, 13 contrôles) est passée de **1/13 à 13/13**, vérifiée dans la session de travail réelle (section 3.2). Elle a révélé une interaction entre deux mesures : avec Administrator protection, la stratégie locale « utilisateur » ne s'applique plus au compte de travail.

Un recoupement indépendant avec la baseline officielle Microsoft « Windows 11 v26H2 » (section 3.1) a confirmé la configuration et conduit à appliquer 4 réglages supplémentaires, dont **Administrator protection** (élévation de privilèges par jeton isolé).

Six attaques simulées (force brute, programme non autorisé, élévation de droits, protocoles hérités, vol d'identifiants) ont été **bloquées ou détectées**. Trois tests d'usage (Windows Update, partage de fichiers, Bureau à distance) montrent que le poste reste utilisable. Voir la section 5.

Points d'attention :
1. BitLocker : les 40 règles de stratégie sont appliquées. Le disque est chiffré (XTS-AES 128) mais **la protection n'est pas active** : le protecteur TPM est refusé par la plateforme virtuelle, et l'alternative par clé USB contredirait deux contrôles CIS (section 6.4). Une règle écrite n'est pas un disque protégé.
2. Credential Guard / VBS : non disponibles sur cette plateforme virtuelle.
3. La liste CIS utilisée est écrite pour la 24H2, alors que le poste est en 26H2 ; aucune liste CIS plus récente n'existe dans l'outil. Contre-mesure faite avec la baseline Microsoft 25H2 (section 3.3).
4. Score officiel non mesuré : l'outil CIS-CAT exige une inscription nominative, à faire par l'auteur (R9).
5. Les échecs de connexion sont journalisés mais **aucune alerte temps réel** n'existe.

---

## 2. Périmètre, méthode et limites

**Méthode** : cycle baseline, audit, écarts, durcissement par lots, ré-audit, preuves, tests d'attaque.

1. Baseline : inventaire (systeminfo, comptes, ports, pare-feu, partages, services, Defender, fonctionnalités) puis score initial HardeningKitty en mode Audit.
2. Durcissement : 20 lots, chacun appliqué avec **sauvegarde** de l'état précédent (fichier `sauvegarde-*.csv`) et suivi d'une **mesure** dans un fichier neuf (`apres_*.csv`).
3. Ré-audit : mesure après chaque lot ; le gain réel a été comparé au gain annoncé.
4. Tests d'attaque : six scénarios exécutés avec un compte standard de test.

**Outil** : HardeningKitty v0.9.4, dépôt officiel GitHub (scipag/HardeningKitty, tag v.0.9.4), SHA-256 `CB1B9E8EC531DE2E22F5DC0D178059E4A4836B54935DCD856EF4414A7FFDC14D`.

**Limites à connaître** :
- **Version** : le poste a reçu une mise à jour de fonctionnalités pendant le lab et est passé de la 24H2 (build 26100) à la **26H2 (build 26300.9974)**, vérifié dans le registre. La liste CIS est celle de la 24H2 ; elle reste utilisable, mais ce n'est pas une liste certifiée pour la 26H2.
- **Mesure de configuration** : HardeningKitty lit les paramètres (registre, stratégie de sécurité). Il ne prouve pas à lui seul le comportement. C'est pourquoi la section 5 ajoute des tests.
- **Poste isolé** : pas de domaine, donc les contrôles propres à l'Active Directory (LAPS, Kerberos) sont préparés mais sans effet ici.
- **Une seule machine, une seule mesure par lot** : pas d'échantillonnage.
- **Incident** : une coupure d'alimentation de la VM pendant la mise à jour a eu lieu ; au redémarrage, la mesure de contrôle a redonné exactement 561 conformes, aucun réglage n'a été perdu.
- **Incident du 16/12/2026** : écran bleu `0xEF CRITICAL_PROCESS_DIED` pendant une recherche de fichiers en lecture seule, précédé d'une réinitialisation du disque virtuel. Événements 41 et 6008, pas de vidage mémoire. Cause probable : hôte saturé (2,2 Go de mémoire libre sur 16 Go). Aucun réglage perdu (score CIS identique, 618, à la mesure suivante).
- **Outil non officiel** : HardeningKitty n'est pas l'outil du CIS. L'évaluation officielle (CIS-CAT) n'a pas été faite (R9).

---

## 3. Résultats avant / après

| Étape | Score | Conformes /647 |
|---|---|---|
| Baseline | 3,29 | 165 |
| Après lots 1 à 3 (identité, réseau, journalisation) | 3,40 | 189 |
| Après lots 4 à 5 (Defender / ASR, surface d'attaque) | 3,59 | 222 |
| Après lot 7 (LSA, WDigest, UAC) | 3,61 | 225 |
| Après lot 8 (pare-feu) | 3,70 | 243 |
| Après lot 9 (audit avancé) | 3,74 | 253 |
| Après lot 10 (droits utilisateurs) | 3,80 | 263 |
| Après lot 11 (options de sécurité) | 3,91 | 285 |
| Après lot 12 (services) | 4,10 | 319 |
| Après lot 13 (petits groupes) | 4,30 | 353 |
| Après lot 14 (Defender, modèles d'administration) | 4,48 | 384 |
| Après lot 15 (Windows Update) | 4,54 | 395 |
| Après lot 16 (composants Windows) | 4,97 | 470 |
| Après lot 17 (réseau) | 5,15 | 500 |
| Après lot 18 (système) | 5,50 | 561 |
| Après lot 19 (Remote Desktop) | 5,59 | 577 |
| Après les 2 contrôles WinHTTP | 5,61 | 579 |
| Après lot 20 (BitLocker, stratégie) | 5,84 | 619 |
| **Après les 4 écarts Microsoft (NetBIOS à 0 plus strict que CIS)** | **5,83** | **618** |

Remarque : le lot 6 (AppLocker) n'apparaît pas car la liste CIS le mesure très peu (score inchangé à 222) ; il est vérifié par le test 3 de la section 5.

### 3.1 Recoupement avec la baseline Microsoft (Policy Analyzer)

Objectif : un deuxième regard indépendant de CIS/HardeningKitty. Référence : « Windows 11 v26H2 Security Baseline v2 » (Microsoft Security Compliance Toolkit), même version que le poste. Outil : Policy Analyzer v4.0.2004.13001, mode « Compare Effective State » (état réel de la machine). Le script d'installation de la baseline n'a **pas** été exécuté, pour ne pas écraser la configuration auditée.

Résultat : 426 réglages comparés, 199 identiques, 227 différents.
- 22 à valeur différente : 16 **plus stricts** que Microsoft (audits Succès et Échec, SMB 3.1.1 minimum, chiffrement UNC, verrouillage de compte 5/15/15, etc.), 2 faux écarts de format, 4 moins stricts.
- 205 non configurés chez nous : en grande partie Internet Explorer (obsolète sous Windows 11), Device Guard (limite de plateforme), Kerberos (domaine) ; les réglages posés par commande Defender apparaissent vides car l'outil lit seulement les clés de stratégie.

Écarts traités (snapshot `03-avant-ecarts-microsoft` pris avant, sauvegarde `.reg` de chaque clé) :

| Réglage | Avant | Après | Remarque |
|---|---|---|---|
| Exclusions Defender masquées aux admins locaux | non défini | 1 | Un attaquant admin ne lit plus la liste des exclusions |
| SmartScreen (stratégie) | non défini | 1 | Réputation des fichiers et sites imposée |
| NetBIOS (stratégie DNS client) | 2 (valeur CIS) | 0 | Plus strict que CIS : 1 contrôle CIS passe en non conforme (exception 6.2) |
| Administrator protection | 1 (mode hérité) | 2 | Appliqué après redémarrage. **Preuve** : `whoami` renvoie le compte caché d'élévation `admin_omar`. Retour arrière : valeur 1 et redémarrage |

Restent en recommandations (sans risque démontré) : deux réglages mineurs de mise à jour des signatures Defender et le partage d'échantillons (1 chez nous, 3 chez Microsoft : choix, pas une faille). Environ 64 réglages en petits groupes n'ont pas été classés un à un : **limite assumée** de ce recoupement. L'empreinte SHA-256 du paquet de la baseline n'a pas été relevée (celle de PolicyAnalyzer.zip l'a été).

### 3.2 Section utilisateur CIS (section 19, 13 contrôles)

Ces contrôles se règlent dans le profil de chaque utilisateur (notifications sur l'écran de verrouillage, pièces jointes, Spotlight, Copilot, Windows Installer, etc.). Ils avaient été oubliés dans les 20 lots : **1/13** au départ.

| Étape | Résultat |
|---|---|
| Application par stratégie locale « Configuration utilisateur » (outil Microsoft LGPO, signature vérifiée, sauvegarde `LGPO /b` avant) | 13/13 dans la session d'élévation `ADMIN_omar` |
| Mesure dans la session de travail d'`omar` (non administrateur) | **0/13** |
| Diagnostic | `gpupdate` refusé (événement 7320, accès refusé) ; dernière application de la stratégie utilisateur d'`omar` le 06/12/2026, jour de l'activation d'Administrator protection ; depuis, le service ne traite la stratégie utilisateur que pour `ADMIN_omar` (événements 4001) |
| Correction : écriture des 13 valeurs dans le profil de chaque compte local (`omar`, `testeur`, `ADMIN_omar`), sauvegarde `.reg` avant | 13/13 écrites et relues pour les 3 comptes |
| Vérification dans la session d'`omar` | **13/13** ; tentative de modification par `omar` refusée (« access is not allowed ») |

Constat d'audit : deux mesures de sécurité peuvent se gêner. Administrator protection (plus forte) a été conservée. Limite : les valeurs ne sont pas réappliquées automatiquement ; un compte créé plus tard ne les aura pas. En entreprise, il faut une GPO de domaine ou Intune (R10).

### 3.3 Contre-mesure avec la baseline Microsoft 25H2 (HardeningKitty)

Aucune liste CIS 25H2 ou 26H2 n'existe dans HardeningKitty (dépôt vérifié le 16/12/2026 ; le CIS publie la version 5.1.1 du benchmark, non convertie). La liste de la baseline Microsoft 25H2, signée et déjà présente dans l'outil, a été utilisée comme référence la plus proche de la 26H2.

| Mesure (16/12/2026, 12:34) | Contrôles | Conformes | Écarts |
|---|---|---|---|
| CIS 24H2 machine (contre-vérification) | 647 | 618 | 29, identiques |
| CIS 24H2 utilisateur (session `omar`) | 13 | 13 | 0 |
| Microsoft 25H2 machine | 438 | 265 | 173 |
| Microsoft 25H2 utilisateur | 5 | 2 | 3 (Internet Explorer) |

Lecture des 173 écarts Microsoft :
- 133 concernent **Internet Explorer**, retiré de Windows 11 et hors CIS : risque faible.
- 7 concernent **Device Guard / VBS** : limite de plateforme (section 6.4).
- Plusieurs sont **plus stricts** chez nous : élévation par mot de passe, SMB 3.1.1 minimum, chemins UNC avec chiffrement, audit des succès et des échecs, refus RDP aux invités.
- 12 ne s'appliquent qu'à un **domaine** : hachage des certificats KDC et Kerberos, LAPS pour DSRM, Kerberos pour RPC.
- Quelques-uns sont des **contradictions CIS / Microsoft** : protection cloud de Defender (MAPS désactivé par CIS niveau 2, activé par Microsoft), LSASS (exception CIS déjà documentée).
- Restent des **écarts mineurs réels**, non appliqués : deux règles ASR (rançongiciels, qui dépend du cloud ; PSExec/WMI), une tâche Xbox, la version maximale de SMB (R11).

---

## 4. Constats par domaine

| Domaine | Avant | Après | Preuve (dans la VM, `C:\Audit`) |
|---|---|---|---|
| Mots de passe | Longueur 0, historique aucun, seuil de verrouillage 10 | Longueur 14, historique 24, seuil 5, durée 15 min | `identite-avant.txt`, `identite-apres.txt` |
| Réseau | LLMNR et NetBIOS actifs, LM Compatibility 3 | LLMNR off, NetBIOS off, NTLMv2 seul (niveau 5), signature SMB exigée | `reseau-avant.txt`, `reseau-apres.txt` |
| Journalisation | Audit minimal | 14 sous-catégories d'audit, ligne de commande des processus, PowerShell (blocs de script et modules), journal Sécurité 192 Mo | `audit-avant.txt`, `audit-apres.txt` |
| Protection du poste | Règles ASR et réglages Defender par défaut | Protection cloud élevée, règles ASR, protection contre les altérations (lots 4 et 14) | rapports `apres_defender.csv` |
| Contrôle des applications | Aucun | AppLocker en blocage (après une phase d'audit) | test 3 |
| Identité système | Réglages par défaut | LSA protégé (RunAsPPL = 2), WDigest désactivé, UAC durci | tests 4 et 6 |
| Pare-feu | Réglages par défaut | Politiques par profil appliquées (lot 8) | journal, lot 8 |
| Droits et options de sécurité | Valeurs par défaut | Lots 10 et 11 appliqués, 7 droits en exception | journal, lots 10 et 11 |
| Mises à jour | Pas de stratégie | Stratégie Windows Update (11 contrôles) | `apres_wupdate.csv` |
| Chiffrement du disque | Aucune règle | 40 règles BitLocker écrites ; disque chiffré mais **protection non activable** dans la VM (section 6.4) | `apres_bitlocker.csv`, `manage-bde -status` |
| Élévation de privilèges | Mode d'approbation hérité | **Administrator protection** (jeton admin isolé et temporaire, compte caché `admin_omar`) | `whoami` dans une console admin (section 3.1) |
| Profils utilisateurs (CIS section 19) | 1/13 | 13/13 dans la session d'`omar`, non modifiable par l'utilisateur | captures `cis-user-*.png` (section 3.2) |

---

## 5. Tests d'attaque

Compte de test : `testeur`, utilisateur standard. Aucun outil de vol d'identifiants n'a été lancé : la protection de LSASS est prouvée par son état.

| # | Attaque simulée | Contrôle testé | Verdict | Preuve |
|---|---|---|---|---|
| 1 | Force brute sur `testeur` (6 essais, seuil 5) | Verrouillage de compte | **Bloqué** | Erreurs 1326 puis 1909 au 6e essai ; compte « Locked » |
| 2 | Même attaque, vue défense | Journalisation | **Détecté** | 6 événements 4625 et 1 événement 4740 (verrouillage, 10:32:48) |
| 3 | Lancer un exécutable depuis `C:\Users\Public` | AppLocker | **Bloqué** | « This program is blocked by group policy » |
| 4 | Élévation de droits depuis un compte standard | UAC | **Bloqué** | Même message ; cause exacte (UAC ou AppLocker) non isolée |
| 5 | Protocoles hérités | Réseau | **Bloqué** | SMBv1 désactivé, LLMNR 0, NTLM niveau 5, NetBIOS 2 (porté à 0 ensuite, section 3.1) |
| 6 | Vol d'identifiants en mémoire | LSASS, WDigest | **Protégé** | RunAsPPL = 2, WDigest 0, événement Wininit 12 « protected process with level: 4 » |

Réglages UAC relevés : EnableLUA 1, ConsentPromptBehaviorAdmin 2, ConsentPromptBehaviorUser 0, FilterAdministratorToken 1.

Nuances :
- **Détecté n'est pas alerté** : les événements sont dans le journal local, personne ne les lit en temps réel (voir recommandation R1).
- **LSASS** : RunAsPPL vaut 2 (protection active sans verrou UEFI). Le contrôle CIS 18.9.26.2 demande 1 (avec verrou). L'exception est donc maintenue.

### 5.1 Tests d'usage (le poste reste utilisable)

Un durcissement qui empêche de travailler n'est pas réussi. Trois usages courants ont été vérifiés après tous les changements (état 618/647, Administrator protection active). Captures : `D:\durcissement\Preuves\`.

| # | Usage | Résultat | Verdict |
|---|---|---|---|
| 1 | Windows Update | Serveur joignable (port 443) ; la recherche de mises à jour fonctionne (0 en attente, poste à jour) | **Réussi** |
| 2 | Partage de fichiers (SMB) | Partage de test créé, lu par le réseau, puis supprimé ; SMB 3.1.1, signature active | **Réussi** (en boucle locale) |
| 3 | Bureau à distance | Désactivé par stratégie, port 3389 fermé, service arrêté, règles de pare-feu désactivées ; s'il est rouvert : authentification réseau (NLA), TLS et chiffrement élevé imposés | **Conforme** (fermé et durci) |

Limites : le test 2 n'a pas traversé le pare-feu entrant (aucune deuxième machine allumée) et le test 3 vérifie la configuration sans connexion réelle (réseau NAT). Les deux seront rejoués avec le lab Active Directory. Constat annexe : avec Administrator protection, la session de travail standard (Terminal, PowerShell, invite de commandes) fonctionne normalement.

---

## 6. Registre des exceptions et des risques acceptés

29 contrôles non conformes : 21 exceptions et 8 limites de plateforme. Niveaux de risque et justifications : **propositions de l'auteur, à valider par le propriétaire du risque.**

### 6.1 Non applicable ou faux positif (4)

| ID CIS | Contrôle | Justification |
|---|---|---|
| 5.3.2 | Computer Browser (service) | Service supprimé de Windows 11 ; HardeningKitty le signale lui-même comme faux positif possible |
| 2.2.14.2 | Créer des liens symboliques (Hyper-V) | Rôle Hyper-V non installé |
| 2.2.29.2 | Ouvrir une session en tant que service (Hyper-V) | Rôle Hyper-V non installé |
| 2.2.29.3 | Ouvrir une session en tant que service (Application Guard) | Application Guard non installé |

### 6.2 Exceptions justifiées (15)

| ID CIS | Contrôle | Justification | Risque résiduel | Contrôle compensatoire |
|---|---|---|---|---|
| 18.10.11.1 | Caméra | Besoin métier possible (visioconférence) ; pas de caméra sur la VM | Faible | Décision de politique à prendre par métier |
| 18.10.66.1 à 66.4 | Microsoft Store (4) | Bloquer le Store empêche la mise à jour des applications Windows | Faible | AppLocker bloque les exécutables non autorisés |
| 18.6.19.2.1 | Désactiver IPv6 | Désactivation non supportée par Microsoft, peut casser des composants | Faible | Pare-feu actif, LLMNR et NetBIOS désactivés |
| 2.2.16 | Refuser l'accès réseau (Local account) | Bloquerait les connexions réseau des comptes locaux, dont ceux du lab | Moyen | Verrouillage de compte, journalisation |
| 5.23.1 (x2) | Service Serveur (LanmanServer) | Nécessaire au partage de fichiers et à l'administration à distance | Moyen | Pare-feu, signature SMB exigée, SMBv1 désactivé |
| 5.34.1, 5.34.2 | WpnService (notifications) | Gain de sécurité faible, impact sur l'interface non démontré | Faible | Aucun requis |
| 2.2.23 | Générer des audits de sécurité | SID supplémentaire d'origine système, non traduisible, le retirer pourrait casser un composant | Faible | Aucun requis |
| 2.2.24 | Se faire passer pour un client après authentification | Même SID supplémentaire non identifiable | Faible | Aucun requis |
| 2.2.29.1 | Ouvrir une session en tant que service | « ALL SERVICES » est nécessaire au démarrage des services | Faible | Aucun requis |
| Valeur `EnableNetbios` (client DNS) | NetBIOS : CIS attend 2, le poste est à 0 | **Écart plus strict que CIS**, choisi pour suivre la baseline Microsoft : NetBIOS désactivé partout | Aucun (plus sûr) | Valeur 0 vérifiée ; sert aussi de preuve de durcissement |

### 6.3 Provisoires, à rouvrir avec le lab Active Directory (2)

| ID CIS | Contrôle | Pourquoi provisoire |
|---|---|---|
| 2.3.11.4 | Types de chiffrement Kerberos (AES seulement) | Dépend du domaine ; à tester sur `HARD-DC01` |
| 18.6.8.7 | Lanman Workstation : chiffrement SMB requis | Casse la connexion à des serveurs sans chiffrement SMB 3 ; à tester avec le lab AD |

### 6.4 Limites de plateforme (8)

| ID CIS | Contrôle | Constat | Action |
|---|---|---|---|
| 18.9.5.1 à 5.7 | Device Guard (7 réglages : VBS, Credential Guard, HVCI, Secure Launch, etc.) | `DeviceGuardAvailableSecurityProperties` vide ; la VM n'expose pas la virtualisation requise | Retester sur machine physique ou avec la virtualisation imbriquée |
| 18.9.26.2 | LSASS en processus protégé avec verrou UEFI (valeur 1) | RunAsPPL = 2 (protection active sans verrou) | Choix délibéré : un verrou UEFI est difficile à retirer |

**BitLocker : protection non activable dans cette VM (constat hors décompte des 647 contrôles).** Les 40 règles de stratégie sont conformes, mais l'activation réelle a échoué : le disque C: est chiffré (XTS-AES 128, 100 %) sans protecteur de démarrage ; le mot de passe de récupération a été créé, le protecteur TPM est refusé (code `0xc0310116`, « les valeurs PCR du TPM ne correspondent pas au journal TCG »). Diagnostic : TPM 2.0 sain mais « PCR7 Binding State : Binding Not Possible » ; un profil de validation sans PCR 7 (PCR 0, 2, 4, 11) a donné la même erreur et a été annulé. **Cause probable : limite de la plateforme VirtualBox, non une erreur de configuration.** Risque résiduel : un disque lu hors ligne n'est pas protégé tant qu'aucun protecteur n'est actif. Action : valider l'activation (protecteurs TPM et récupération, protection active) sur une machine physique (voir R2). Aucune solution de contournement n'a été forcée.

**Deuxième tentative (16/12/2026) : clé de démarrage sur une clé USB virtuelle, sans TPM.** Snapshot `05-avant-bitlocker-cle-usb` pris avant. Il a fallu autoriser BitLocker sans TPM (`EnableBDEWithNoTPM = 1`), ce qui contredit le contrôle CIS **18.10.10.2.14**. L'ajout de la clé a ensuite échoué (code `0x8031005e`, « la stratégie n'autorise pas la création d'une clé de récupération ») : sans TPM, une clé de démarrage est une clé externe de 256 bits, interdite par le contrôle CIS **18.10.10.2.6** (`OSRecoveryKey = 0`). De plus, le contrôle 18.10.10.3.14 met en lecture seule toute clé USB non chiffrée. Protéger le disque de cette VM aurait coûté 2 contrôles CIS (616/647). **Décision de l'auteur : annuler et garder la conformité CIS.** Retour arrière vérifié : stratégie réimportée depuis la sauvegarde, état BitLocker identique à avant, disque USB retiré. Ce compromis entre « disque réellement protégé » et « conformité à la lettre » est un risque accepté, valable seulement pour la VM de lab.

Les IDs 18.6.19.2.1 et 18.6.8.7 ont été relevés dans la liste CIS officielle de HardeningKitty v.0.9.4 (dépôt GitHub), qui est celle utilisée pour les mesures.

---

## 7. Cartographie vers les référentiels (indicative)

Sources des rapprochements :
- **ANSSI** : numéros et intitulés lus dans le Guide d'hygiène informatique officiel (messervices.cyber.gouv.fr). Là où le numéro de la mesure n'a pas pu être confirmé, seule la section du guide est indiquée.
- **ISO/IEC 27001:2022 et NIST SP 800-53 rév. 5** : rapprochements proposés par l'auteur, non issus d'une table officielle de correspondance. Ce sont des rapprochements de principe, à valider par un relecteur avant diffusion.

| Domaine du lot | ISO/IEC 27001:2022 (Annexe A) | NIST SP 800-53 rév. 5 | ANSSI (Guide d'hygiène) |
|---|---|---|---|
| Mots de passe et verrouillage | A.5.17, A.8.5 | IA-5, AC-7 | Mesures 10 et 11 (mots de passe) |
| Journalisation et audit | A.8.15, A.8.16 | AU-2, AU-12 | Section IX « Superviser, auditer, réagir » (numéro de mesure non confirmé) |
| Réseau, protocoles hérités | A.8.20, A.8.21 | CM-7, SC-8 | Section V « Sécuriser le réseau » (numéro de mesure non confirmé) |
| Defender / ASR | A.8.7 | SI-3 | Mesure 14 (niveau de sécurité minimal du parc) |
| AppLocker | A.8.19 | CM-7, CM-11 | Mesure 14 (niveau de sécurité minimal du parc) |
| UAC, droits, LSA | A.5.15, A.5.18, A.8.2 | AC-6, IA-5 | Mesure 29 (limiter les droits d'administration sur les postes) |
| Configuration générale (modèles d'administration) | A.8.9 | CM-6 | Mesure 14 ; mesure 16 si la configuration est centralisée (GPO, domaine) |
| Mises à jour | A.8.8 | SI-2 | Mesure 34 (politique de mise à jour) |
| BitLocker, supports amovibles | A.8.24 | SC-28 | Mesure 15 (supports amovibles) ; mesure de chiffrement non confirmée |
| Ce rapport (audit puis ré-audit) | A.5.36, A.8.9 | CA-2, CA-7 | Mesure 38 (contrôles et audits réguliers) |

---

## 8. Recommandations

| # | Recommandation | Priorité | Responsable |
|---|---|---|---|
| R1 | Envoyer les événements 4625 et 4740 vers un SIEM avec alerte (détecté, pas alerté) | Haute | RSSI avec l'équipe de supervision (rôle proposé) |
| R2 | Activer la **protection** BitLocker (protecteurs TPM et récupération) sur machine physique, conserver la clé de récupération hors du poste (AD DS en production) ; non réalisable sur la VM (section 6.4) | Haute | Administrateur système, validé par le RSSI (rôle proposé) |
| R3 | Rejouer les 8 limites de plateforme (Device Guard, LSASS verrouillé) sur machine physique | Moyenne | Administrateur système (rôle proposé) |
| R4 | Rouvrir les 2 exceptions provisoires (Kerberos AES, chiffrement SMB client) avec le lab Active Directory | Moyenne | Administrateur Active Directory (rôle proposé) |
| R5 | Mettre à jour la liste de contrôles à la version CIS correspondant à la 26H2 dès qu'elle existe (benchmark CIS 5.1.1 publié, pas encore converti pour HardeningKitty) | Moyenne | RSSI (rôle proposé) |
| R6 | Revoir ce registre d'exceptions à date fixe (par exemple tous les 6 mois) | Basse | RSSI, propriétaires des risques (rôle proposé) |
| R7 | Fin de lab : désactiver le compte de test `testeur` et changer le mot de passe administrateur (il a circulé hors du poste pendant le lab) | Haute | Administrateur système (rôle proposé) |
| R8 | Rejouer les tests d'usage 2 et 3 à travers le réseau (pare-feu entrant, connexion RDP réelle si elle est autorisée) | Basse | Administrateur système (rôle proposé) |
| R9 | Obtenir le score officiel avec **CIS-CAT Lite** : l'auteur s'inscrit sur learn.cisecurity.org/cis-cat-lite (formulaire nominatif), copie l'archive dans `D:\durcissement\Partage`, puis l'évaluation « Windows 11 Enterprise » est lancée dans la VM depuis une console administrateur ; comparer avec les 618/647 de HardeningKitty | Moyenne | Auteur (inscription), administrateur système (évaluation) |
| R10 | Imposer la section utilisateur CIS par un mécanisme central (GPO de domaine ou Intune), car l'écriture directe dans les profils ne couvre pas les comptes créés plus tard ; vérifier le comportement d'Administrator protection avec une GPO de domaine dans le lab AD | Moyenne | Administrateur Active Directory (rôle proposé) |
| R11 | Étudier les écarts mineurs de la baseline Microsoft 25H2 : règles ASR PSExec/WMI (mode audit d'abord) et rançongiciels (dépend de la protection cloud), tâche XblGameSave | Basse | Administrateur système (rôle proposé) |
| R12 | Libérer de la mémoire sur l'hôte de virtualisation (incident `0xEF` du 16/12/2026) | Basse | Auteur |

Les responsables sont des **rôles proposés** par l'auteur ; les noms sont à renseigner par l'organisation.

---

## 9. Preuves et traçabilité

Dans la VM : `C:\Audit\01-baseline` (état initial), `C:\Audit\02-hardening` (rapports `apres_*.csv`, listes `liste-*.csv`, sauvegardes `sauvegarde-*.csv`), `C:\Audit\Outils\HardeningKitty-v.0.9.4`.

Sur l'hôte : `D:\durcissement\JOURNAL_Hardening_Windows.md` (commandes, décisions et corrections par lot) et `D:\durcissement\Preuves\` (captures : score final, Administrator protection, BitLocker, tests d'usage). La capture qui affichait la clé de récupération BitLocker a été volontairement exclue des preuves.

Snapshots VirtualBox : `02-avant-couche-plateforme` (pris à chaud avant les règles BitLocker), `03-avant-ecarts-microsoft` (avant l'application des écarts Microsoft), `04-avant-bitlocker` (avant la tentative d'activation de BitLocker) et `05-avant-bitlocker-cle-usb` (avant la 2e tentative). Sauvegardes de registre : `sauvegarde-ecarts-*.reg`, `sauvegarde-fve-avant-cle-usb.reg`, dossier `sauvegarde-hkcu-avant-cis19`, sauvegarde LGPO `lgpo-sauvegarde-avant-user`. Rapports finaux (copiés dans `D:\durcissement\Mesures\`) : `final_cis24h2_machine_20261216-1234.csv` (618/647), `final_msft25h2_machine_20261216-1234.csv`, `final_msft25h2_user_20261216-1234.csv`, `synthese_mesures_20261216-1234.csv`. Scripts : `cis-user-apply.ps1`, `cis-user-profils.ps1`, `mesures-finales.ps1`, `bitlocker-cle-usb.ps1` (dans `D:\durcissement\Partage\`).

Corrections de l'auteur en cours de route (transparence) : 
- annonces de comptage rectifiées par la mesure aux lots 15 (11 contrôles et non 10) et 18 (61 contrôles et 8 exceptions, et non 60 et 9) ;
- le « 26300 » de la VM avait d'abord été mal interprété, avant d'être confirmé par le registre ;
- le rapport HardeningKitty écrit deux fois dans le même fichier doublait les chiffres ; une règle de fichier neuf par mesure a été adoptée ;
- **section utilisateur CIS oubliée** : les 20 lots ne couvraient que la liste « machine » ; les 13 contrôles utilisateur ont été ajoutés le 16/12/2026, après relecture ;
- **première mesure utilisateur trompeuse** : le 13/13 obtenu dans la console d'élévation mesurait le profil d'`ADMIN_omar`, pas celui d'`omar` ; la vraie mesure (0/13) a conduit au diagnostic de la section 3.2 ;
- **incident lors des écarts Microsoft** : une commande avec `New-Item -Force` a effacé des réglages Defender dans une clé de stratégie existante (la remesure a révélé 577 au lieu de 619). Détecté par la mesure, corrigé en réimportant la sauvegarde faite juste avant, puis remesuré (618, un seul contrôle de moins, attendu). Leçon : sauvegarder avant, mesurer après, et ne jamais utiliser `New-Item -Force` sur une clé existante.
