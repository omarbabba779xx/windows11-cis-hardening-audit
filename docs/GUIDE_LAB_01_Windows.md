# Lab 01 : Audit et durcissement Windows 11 (VM HARD-WIN11)

Objectif : apprendre le cycle d'un auditeur technique / consultant GRC :
**état initial (baseline) → audit → écarts → durcissement → ré-audit → preuves**.

## 0. Ce qui est déjà prêt
- Hyperviseur : VirtualBox 7.2 (déjà installé)
- VM : `HARD-WIN11` (4 Go RAM, 2 CPU, 60 Go, UEFI + Secure Boot + TPM 2.0, réseau NAT)
- Emplacement : `D:\durcissement\VMs\HARD-WIN11`
- Il reste à fournir l'ISO Windows.

## 1. Obtenir l'ISO (à faire par vous)
Télécharger **Windows 11 Enterprise Evaluation** (90 jours, gratuit) depuis le Microsoft Evaluation Center
(chercher "Windows 11 Enterprise evaluation"). Enterprise est nécessaire pour tester AppLocker,
Credential Guard, etc. Placer l'ISO dans `D:\durcissement\ISO\`.

## 2. Installer
1. VirtualBox → HARD-WIN11 → Configuration → Stockage → lecteur optique vide → choisir l'ISO.
2. Démarrer, appuyer sur une touche pour booter sur le DVD.
3. Installation : "Je n'ai pas de clé", Enterprise, personnalisée, disque de 60 Go.
4. Si le programme refuse l'installation (TPM / réseau), voir la section Dépannage.
5. Créer un compte local `auditeur` (mot de passe de lab).
6. Installer les Additions invité (menu Périphériques), puis redémarrer.
7. **Prendre un snapshot : `00-Install-propre`.**

## 3. Baseline (état AVANT durcissement), à documenter
Chaque étape = une capture d'écran + le nom du fichier de sortie.

| # | Action | Preuve |
|---|--------|--------|
| 1 | `winver`, `systeminfo` | capture + sortie |
| 2 | Installer **Microsoft Security Compliance Toolkit** (Policy Analyzer + LGPO) | capture |
| 3 | Télécharger la **baseline Microsoft Windows 11** (SCT) | dossier |
| 4 | Lancer **CIS-CAT Lite** (benchmark CIS Windows 11) ou **HardeningKitty** | rapport HTML, score initial |
| 5 | Lancer **PingCastle** (plus tard, pour l'AD) | n/a |
| 6 | Lister : services, ports ouverts (`netstat -ano`), comptes locaux, partages (`net share`), programmes | sorties texte |

**Snapshot : `01-Baseline-avant-hardening`.**

## 4. Durcissement, par thèmes (un snapshot à la fin de chaque thème)
1. **Comptes et mots de passe** : politique de mot de passe, verrouillage de compte, renommer/désactiver Administrator, droits utilisateurs.
2. **Journalisation et audit** : politique d'audit avancée, taille des journaux, PowerShell Script Block Logging.
3. **Réseau** : désactiver SMBv1, LLMNR, NetBIOS, NTLMv1 ; pare-feu activé sur les 3 profils ; RDP restreint (NLA).
4. **Protection des postes** : BitLocker (TPM), Secure Boot, Credential Guard / VBS, Defender (ASR rules, protection contre les altérations), SmartScreen.
5. **Surface d'attaque** : services inutiles, fonctionnalités optionnelles, AutoRun, macros, WSH.
6. **Mises à jour** : Windows Update configuré.
7. **Applications** : AppLocker ou WDAC (mode audit d'abord).

Outils : `gpedit.msc`, `secpol.msc`, `auditpol`, PowerShell, LGPO.exe.
Référentiels : CIS Benchmark Windows 11, ANSSI (guide de configuration), Microsoft Security Baseline.

## 5. Ré-audit et livrable
1. Relancer CIS-CAT / HardeningKitty : score après.
2. Tableau avant/après avec les écarts restants et leur justification (exception acceptée ou risque résiduel).
3. Rapport (modèle) : périmètre, méthode, référentiel, constats (criticité), recommandations, preuves.
   C'est le vrai livrable d'un consultant GRC. Il faut le lier aux contrôles ISO 27001 (Annexe A) ou NIS2 si besoin.

## 6. Suite du parcours
- Lab 02 : Linux (Ubuntu Server ou Debian) → CIS + Lynis + OpenSCAP.
- Lab 03 : Active Directory (Windows Server 2022 Evaluation, contrôleur de domaine + le poste Win11 joint au domaine) → PingCastle, BloodHound, GPO de durcissement, tiering.
  Le réseau passera en "réseau interne" pour isoler le lab.

## Dépannage
- **"Ce PC ne peut pas exécuter Windows 11"** : Shift+F10, `regedit`, créer `HKLM\SYSTEM\Setup\LabConfig` avec DWORD `BypassTPMCheck=1` et `BypassSecureBootCheck=1`. Ce n'est normalement pas nécessaire ici.
- **Pas de réseau pendant l'installation** : Shift+F10, `OOBE\BYPASSNRO`, redémarrer, "Je n'ai pas Internet".
- **Écran noir au démarrage** : vérifier que la carte graphique est VBoxSVGA et que la mémoire vidéo est à 128 Mo.
- **Lenteur** : si Hyper-V / WSL2 est actif sur l'hôte, VirtualBox utilise le moteur Hyper-V et devient plus lent.
