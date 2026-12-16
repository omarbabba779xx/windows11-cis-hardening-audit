<div align="center">

# Durcissement et audit de conformité d'un poste Windows 11 Enterprise

**Référentiel CIS Microsoft Windows 11 Enterprise · Contre-mesure par la baseline de sécurité Microsoft · Démarche GRC complète**

![Plateforme](https://img.shields.io/badge/Plateforme-Windows%2011%20Enterprise%2026H2-0078D4)
![Référentiel](https://img.shields.io/badge/R%C3%A9f%C3%A9rentiel-CIS%20Benchmark%2024H2-2E7D32)
![Conformité machine](https://img.shields.io/badge/Conformit%C3%A9%20machine-618%2F647%20(95%2C5%20%25)-success)
![Conformité utilisateur](https://img.shields.io/badge/Conformit%C3%A9%20utilisateur-13%2F13-success)
![Outil](https://img.shields.io/badge/Mesure-HardeningKitty%20v0.9.4-6A1B9A)
![Statut](https://img.shields.io/badge/Statut-Laboratoire%20termin%C3%A9-lightgrey)

</div>

---

## Présentation

Ce dépôt documente, de bout en bout, le **durcissement d'un poste de travail Windows 11 Enterprise** conformément au **CIS Benchmark**, ainsi que l'**audit de conformité** qui en atteste les effets. Le travail a été conduit dans un laboratoire virtualisé, selon une démarche propre à la gouvernance, à la gestion des risques et à la conformité (GRC) : état initial mesuré, durcissement par lots réversibles, mesure après chaque lot, recoupement par un second référentiel, tests d'attaque et d'usage, registre des exceptions et recommandations.

L'ambition n'est pas d'atteindre un score, mais de **pouvoir justifier chaque écart** : chacun des contrôles non conformes fait l'objet d'une décision motivée, et chaque affirmation est étayée par une preuve.

> **En une phrase** : le poste est passé de **165 à 618 contrôles conformes sur 647** (de 25,5 % à 95,5 %), la section utilisateur du CIS est intégralement conforme (**13/13**) dans la session de travail réelle, et les **29 écarts restants sont tous décidés et justifiés**.

---

## Sommaire

1. [Résultats clés](#1-résultats-clés)
2. [Environnement du laboratoire](#2-environnement-du-laboratoire)
3. [Démarche méthodologique](#3-démarche-méthodologique)
4. [Déroulé détaillé](#4-déroulé-détaillé)
   - [4.1 Installation et préparation du poste](#41-installation-et-préparation-du-poste)
   - [4.2 Durcissement de la configuration machine](#42-durcissement-de-la-configuration-machine)
   - [4.3 Maintien de l'usage du poste](#43-maintien-de-lusage-du-poste)
   - [4.4 Incident de stabilité 0xEF](#44-incident-de-stabilité-0xef)
   - [4.5 Section utilisateur du CIS : diagnostic d'une interaction entre deux mesures](#45-section-utilisateur-du-cis--diagnostic-dune-interaction-entre-deux-mesures)
   - [4.6 Recoupement avec les baselines Microsoft](#46-recoupement-avec-les-baselines-microsoft)
   - [4.7 BitLocker : un arbitrage entre protection effective et conformité](#47-bitlocker--un-arbitrage-entre-protection-effective-et-conformité)
5. [Tests d'attaque](#5-tests-dattaque)
6. [Registre des exceptions](#6-registre-des-exceptions)
7. [Correspondance avec les référentiels](#7-correspondance-avec-les-référentiels)
8. [Recommandations](#8-recommandations)
9. [Limites et transparence](#9-limites-et-transparence)
10. [Organisation du dépôt](#10-organisation-du-dépôt)
11. [Reproduire les mesures](#11-reproduire-les-mesures)

---

## 1. Résultats clés

| Indicateur | Avant | Après |
|---|:---:|:---:|
| Contrôles CIS machine conformes | 165 / 647 (25,5 %) | **618 / 647 (95,5 %)** |
| Score HardeningKitty | 3,29 | **5,83** |
| Contrôles CIS utilisateur conformes (session `omar`) | 1 / 13 | **13 / 13** |
| Écarts sans décision | — | **0** |
| Attaques simulées bloquées ou détectées | — | **6 / 6** |
| Tests d'usage réussis ou conformes | — | **3 / 3** |

| Mesure finale (16/12/2026, 12:34) | Contrôles | Conformes | Écarts |
|---|:---:|:---:|:---:|
| CIS 24H2, configuration machine | 647 | 618 | 29 (tous décidés) |
| CIS 24H2, configuration utilisateur | 13 | 13 | 0 |
| Baseline Microsoft 25H2, machine | 438 | 265 | 173 (analysés, section 4.6) |
| Baseline Microsoft 25H2, utilisateur | 5 | 2 | 3 (Internet Explorer) |

<details>
<summary><strong>Progression lot par lot</strong></summary>

| Étape | Score | Conformes / 647 |
|---|:---:|:---:|
| État initial | 3,29 | 165 |
| Lots 1 à 3 : identité, réseau, journalisation | 3,40 | 189 |
| Lots 4 et 5 : Defender / ASR, surface d'attaque | 3,59 | 222 |
| Lot 7 : LSA, WDigest, UAC | 3,61 | 225 |
| Lot 8 : pare-feu | 3,70 | 243 |
| Lot 9 : audit avancé | 3,74 | 253 |
| Lot 10 : droits utilisateurs | 3,80 | 263 |
| Lot 11 : options de sécurité | 3,91 | 285 |
| Lot 12 : services | 4,10 | 319 |
| Lot 13 : petits groupes de contrôles | 4,30 | 353 |
| Lot 14 : Defender, modèles d'administration | 4,48 | 384 |
| Lot 15 : Windows Update | 4,54 | 395 |
| Lot 16 : composants Windows | 4,97 | 470 |
| Lot 17 : réseau | 5,15 | 500 |
| Lot 18 : système | 5,50 | 561 |
| Lot 19 : Bureau à distance | 5,59 | 577 |
| Contrôles WinHTTP | 5,61 | 579 |
| Lot 20 : stratégie BitLocker | 5,84 | 619 |
| **Écarts issus de la baseline Microsoft** (NetBIOS à 0, plus strict que le CIS) | **5,83** | **618** |

Le lot 6 (AppLocker) n'apparaît pas : la liste CIS le mesure très peu ; son efficacité est démontrée par le test d'attaque n° 3.

</details>

---

## 2. Environnement du laboratoire

| Élément | Valeur |
|---|---|
| Hyperviseur | Oracle VirtualBox 7.2.12 |
| Machine virtuelle | `HARD-WIN11`, groupe de travail (hors domaine) |
| Système | Windows 11 Enterprise Evaluation, 24H2 (build 26100) mis à jour en **26H2 (build 26300.9974)** pendant le laboratoire |
| Référentiel principal | CIS Microsoft Windows 11 Enterprise 24H2 (647 contrôles machine, 13 contrôles utilisateur) |
| Référentiel de recoupement | Microsoft Security Baseline Windows 11 (v26H2 via Policy Analyzer, 25H2 via HardeningKitty) |
| Outil de mesure | [HardeningKitty](https://github.com/scipag/HardeningKitty) v0.9.4, listes signées vérifiées |
| Outils complémentaires | Microsoft LGPO, Microsoft Policy Analyzer, `secedit`, `auditpol`, `manage-bde`, `gpresult` |
| Comptes | `omar` (compte de travail), `testeur` (compte standard de test), `ADMIN_omar` (compte d'élévation créé par Administrator protection) |

---

## 3. Démarche méthodologique

```mermaid
flowchart LR
    A[État initial<br/>inventaire + score] --> B[Analyse des écarts<br/>par domaine]
    B --> C[Durcissement par lot<br/>sauvegarde préalable]
    C --> D[Mesure après lot<br/>fichier neuf]
    D -->|écart entre gain annoncé et gain mesuré| C
    D --> E[Recoupement<br/>baseline Microsoft]
    E --> F[Tests d'attaque<br/>et d'usage]
    F --> G[Registre des exceptions<br/>et recommandations]
```

Quatre principes ont été appliqués de manière constante :

1. **Réversibilité** : chaque lot est précédé d'une sauvegarde de l'état antérieur (fichiers `sauvegarde-*.csv`, exports `.reg`, sauvegarde LGPO) et, pour les changements sensibles, d'un instantané de la machine virtuelle.
2. **Mesure systématique** : chaque lot est suivi d'une mesure dans un **fichier neuf**, afin d'éviter tout cumul de résultats ; le gain mesuré est comparé au gain annoncé.
3. **Preuve plutôt qu'affirmation** : une configuration lue dans le registre ne démontre pas un comportement ; c'est pourquoi des tests d'attaque et d'usage complètent la mesure.
4. **Décision explicite** : aucun écart n'est laissé sans décision (correction, exception justifiée, limite de plateforme ou report motivé).

---

## 4. Déroulé détaillé

### 4.1 Installation et préparation du poste

Le poste est installé avec un **compte local** (il n'est rattaché à aucun domaine ni à un compte Microsoft) et avec les additions invité de VirtualBox, nécessaires au dossier partagé en lecture seule qui sert au transfert des outils et des scripts. Un inventaire initial (comptes, ports, pare-feu, partages, services, Defender) et une première mesure HardeningKitty établissent l'état de départ : **165 contrôles conformes sur 647**.

![Mesure initiale : 165 contrôles conformes sur 647](captures/00-etat-initial/01-score-initial-165-sur-647.png)

*Mesure initiale HardeningKitty, liste CIS machine : score 3,29, 165 contrôles conformes sur 647.*

### 4.2 Durcissement de la configuration machine

Le durcissement a été conduit en **20 lots** thématiques. Les constats principaux, par domaine, sont les suivants.

| Domaine | Avant | Après |
|---|---|---|
| Mots de passe | Longueur 0, aucun historique, verrouillage à 10 essais | Longueur 14, historique 24, verrouillage à 5 essais pendant 15 min |
| Réseau | LLMNR et NetBIOS actifs, LM Compatibility 3 | LLMNR et NetBIOS désactivés, NTLMv2 seul (niveau 5), signature SMB exigée |
| Journalisation | Audit minimal | 14 sous-catégories d'audit, ligne de commande des processus, journalisation PowerShell, journal Sécurité de 192 Mo |
| Protection du poste | Paramètres Defender par défaut | Protection cloud élevée, règles ASR, protection contre les altérations |
| Contrôle des applications | Aucun | AppLocker en mode blocage, après une phase d'audit |
| Identité système | Paramètres par défaut | LSA protégé (`RunAsPPL = 2`), WDigest désactivé, UAC durci |
| Élévation de privilèges | Mode d'approbation hérité | **Administrator protection** : jeton d'administration isolé et temporaire |
| Mises à jour | Aucune stratégie | Stratégie Windows Update (11 contrôles) |
| Chiffrement du disque | Aucune règle | 40 règles BitLocker ; protection non activable dans la VM (section 4.7) |

**Politique de mots de passe.** La complexité, d'abord constatée non conforme, est imposée par `secedit` puis vérifiée par une relecture de la stratégie exportée.

![Politique de mots de passe appliquée par secedit](captures/01-durcissement-machine/01-politique-mot-de-passe-secedit.png)

La comparaison des stratégies exportées avant (`<=`) et après (`=>`) le lot confirme le changement : longueur minimale 14, historique 24, seuil de verrouillage 5, durée et fenêtre de verrouillage 15 minutes.

![Stratégie de mots de passe avant et après](captures/01-durcissement-machine/04-mots-de-passe-avant-apres.png)

**Réseau et identité système.** Une relecture groupée atteste la désactivation des protocoles hérités et la protection des secrets en mémoire : SMBv1 désactivé (serveur et fonctionnalité), LLMNR à 0, NTLMv2 seul (niveau 5), NetBIOS désactivé sur les deux cartes (option 2), `RunAsPPL = 2`, WDigest à 0. L'événement Wininit 12 confirme le démarrage de LSASS en processus protégé.

![Réseau et identité système](captures/01-durcissement-machine/05-reseau-et-identite-systeme.png)

**Journalisation.** Les sous-catégories d'audit manquantes sont activées par `auditpol`, en succès et en échec selon la recommandation CIS.

![Sous-catégories d'audit activées par auditpol](captures/01-durcissement-machine/06-journalisation-auditpol.png)

**Pare-feu.** Avant le lot, l'action entrante par défaut n'était pas configurée et aucun paquet n'était journalisé ; après le lot, les trois profils bloquent le trafic entrant non sollicité et journalisent les paquets bloqués et autorisés dans un fichier de 16 Mo.

![Profils du pare-feu avant et après](captures/01-durcissement-machine/07-pare-feu-avant-apres.png)

**Attribution des droits utilisateurs.** La relecture de la stratégie exportée montre l'accès réseau réservé aux Administrateurs et aux Utilisateurs du Bureau à distance, l'ouverture de session locale réservée aux Administrateurs et aux Utilisateurs, et le refus de session locale pour le groupe Invités (`S-1-5-32-546`).

![Droits utilisateurs après application](captures/01-durcissement-machine/08-droits-utilisateurs.png)

**Microsoft Defender.** Protection cloud élevée (MAPS 2, niveau de blocage 2), blocage des applications potentiellement indésirables, protection réseau active, accès contrôlé aux dossiers en mode audit, règles de réduction de la surface d'attaque (ASR) déployées et protection contre les altérations active ; aucune des protections en temps réel n'est désactivée.

![Configuration de Microsoft Defender](captures/01-durcissement-machine/09-defender-protection-cloud-asr.png)

**Services.** Dix services inutiles ou exposés (registre distant, spouleur d'impression, SSDP, UPnP, géolocalisation, services Xbox) sont arrêtés et désactivés.

![Services arrêtés et désactivés](captures/01-durcissement-machine/10-services-desactives.png)

**AppLocker.** Les règles ont d'abord été déployées en mode audit : l'événement 8003 signale une exécution autorisée qui aurait été bloquée. Après le passage en mode blocage, l'événement 8004 atteste que la même exécution est empêchée.

![AppLocker : audit puis blocage](captures/01-durcissement-machine/11-applocker-audit-puis-blocage.png)

**Administrator protection.** Introduit à la suite du recoupement avec la baseline Microsoft, ce mécanisme impose une authentification explicite pour toute élévation ; la console élevée s'exécute sous un compte d'élévation distinct et caché, `admin_omar`, au niveau d'intégrité élevé.

![whoami sous admin_omar](captures/01-durcissement-machine/02-protection-administrateur-whoami.png)

*Preuve : `whoami` renvoie le compte d'élévation `admin_omar`, au niveau d'intégrité élevé (`S-1-16-12288`).*

**Mesure finale de la configuration machine** : 647 contrôles évalués, **618 conformes**, 29 écarts de sévérité moyenne, **aucun écart de sévérité élevée**.

![Score final CIS : 618 sur 647](captures/01-durcissement-machine/03-score-cis-618-sur-647.png)

### 4.3 Maintien de l'usage du poste

Un durcissement qui empêche de travailler n'est pas un durcissement réussi. Trois usages courants ont été vérifiés après l'ensemble des changements.

| # | Usage | Résultat | Verdict |
|:---:|---|---|---|
| 1 | Windows Update | Serveur joignable sur le port 443 ; recherche de mises à jour fonctionnelle (aucune en attente) | **Réussi** |
| 2 | Partage de fichiers SMB | Partage de test créé, lu puis supprimé ; dialecte SMB 3.1.1, signature active | **Réussi** (boucle locale) |
| 3 | Bureau à distance | Désactivé par stratégie, port 3389 fermé, service arrêté ; si réactivé : NLA, TLS et chiffrement élevé imposés | **Conforme** |

| | |
|:---:|:---:|
| ![Windows Update](captures/02-tests-usage/01-windows-update.png) | ![Partage SMB](captures/02-tests-usage/02-partage-smb.png) |
| *Windows Update joignable et fonctionnel* | *Partage SMB 3.1.1 signé* |
| ![Stratégie RDP](captures/02-tests-usage/03-rdp-strategie.png) | ![RDP fermé](captures/02-tests-usage/04-rdp-pare-feu-et-ecoute.png) |
| *Stratégie du Bureau à distance* | *Règles de pare-feu désactivées, port non à l'écoute, service arrêté* |

### 4.4 Incident de stabilité 0xEF

Le 16/12/2026, le poste a subi un arrêt brutal (`0xEF CRITICAL_PROCESS_DIED`) au cours d'une recherche de fichiers en lecture seule. Les événements **41** (Kernel-Power) et **6008** (arrêt inattendu à 11:46:13) en attestent ; aucun vidage mémoire n'a été produit. La cause la plus probable est la **saturation de l'hôte** (2,2 Go de mémoire libre sur 16 Go). La mesure suivante a redonné exactement **618/647** : aucun réglage n'a été perdu.

![Événements 41 et 6008](captures/03-incident-0xEF/01-evenements-41-et-6008.png)

### 4.5 Section utilisateur du CIS : diagnostic d'une interaction entre deux mesures

Les 13 contrôles de la section 19 du CIS (notifications sur l'écran de verrouillage, pièces jointes, Spotlight, Copilot, Windows Installer, etc.) se règlent dans le **profil de chaque utilisateur**. Ils n'étaient pas couverts par les 20 lots : **1/13** au départ. Leur traitement a mis au jour une interaction non documentée entre deux mesures de sécurité.

![Mesure initiale de la section utilisateur : 1 sur 13](captures/04-cis-section-utilisateur/00-mesure-initiale-1-sur-13.png)

*Mesure initiale de la section utilisateur, avec une liste dont la signature est vérifiée : 1 contrôle conforme sur 13.*

**Étape 1 : une première mesure trompeuse.** Après application par l'outil Microsoft LGPO (stratégie locale « Configuration utilisateur »), la mesure réalisée depuis la console élevée indique 13/13. Or cette console s'exécute sous `ADMIN_omar` : elle mesure donc le profil du compte d'élévation, et non celui du compte de travail.

![Mesure élevée : 13 sur 13 pour ADMIN_omar](captures/04-cis-section-utilisateur/01-mesure-elevee-13-sur-13.png)

**Étape 2 : la mesure dans la session réelle.** Mesurée dans la session d'`omar` (avec une méthode compatible avec le mode de langage restreint qu'impose AppLocker), la section utilisateur est en réalité à **0/13**.

![Session omar : 0 sur 13](captures/04-cis-section-utilisateur/02-session-omar-0-sur-13.png)

**Étape 3 : le diagnostic.** La mise à jour de la stratégie utilisateur échoue (événement **7320**, contrôle d'accès refusé, code `0x5`) ; `gpresult` montre que la dernière application de la stratégie utilisateur d'`omar` date du **06/12/2026**, jour de l'activation d'Administrator protection ; enfin, le traitement de la stratégie utilisateur à l'ouverture de session (**événement 4001**) n'a lieu **que pour `ADMIN_omar`**.

| | |
|:---:|:---:|
| ![gpupdate en échec](captures/04-cis-section-utilisateur/03-gpupdate-utilisateur-echec.png) | ![Événements 7320](captures/04-cis-section-utilisateur/04-evenements-7320.png) |
| *Échec de la mise à jour de la stratégie utilisateur* | *Événements 7320 : contrôle d'accès refusé (`0x5`)* |

| | |
|:---:|:---:|
| ![gpresult](captures/04-cis-section-utilisateur/05-gpresult-omar.png) | ![Événements 4001](captures/04-cis-section-utilisateur/06-evenement-4001-admin-omar-seul.png) |
| *Dernière application pour `omar` : 06/12/2026* | *Événements 4001 : uniquement `ADMIN_omar`* |

**Étape 4 : la correction.** Administrator protection, mesure la plus forte, a été conservée. Les 13 valeurs ont été écrites directement dans la ruche de registre de **chaque profil local** (`omar`, `testeur`, `ADMIN_omar`), après sauvegarde `.reg`, puis relues.

![Écriture dans les ruches des trois profils](captures/04-cis-section-utilisateur/07-ecriture-ruches-profils.png)

**Étape 5 : la vérification.** Dans la session d'`omar`, la mesure donne **13/13**, et la tentative de modification par l'utilisateur est **refusée** (« Requested registry access is not allowed ») : la configuration n'est pas contournable par le compte de travail.

![13 sur 13 pour omar, modification refusée](captures/04-cis-section-utilisateur/08-omar-13-sur-13.png)

> **Constat d'audit.** Deux mesures de sécurité peuvent se neutraliser mutuellement : avec Administrator protection, la stratégie locale « utilisateur » ne s'applique plus au compte de travail. La correction retenue n'est pas réappliquée automatiquement et ne couvre pas les comptes créés ultérieurement ; en environnement d'entreprise, ces contrôles doivent être imposés par une GPO de domaine ou par Intune (recommandation R10).

### 4.6 Recoupement avec les baselines Microsoft

Aucune liste CIS postérieure à la 24H2 n'est disponible dans HardeningKitty, alors que le poste est en 26H2. La liste **signée** de la baseline Microsoft 25H2, déjà fournie avec l'outil, a donc été utilisée comme référence indépendante la plus proche ; sa signature a été vérifiée avant usage.

![Vérification de la signature de la liste](captures/05-baseline-microsoft-25h2/01-hardeningkitty-signature-verifiee.png)

Résultat : **265 conformes sur 438**. L'analyse des **173 écarts** montre qu'ils ne traduisent pas de faiblesse significative :

| Catégorie d'écart | Nombre | Lecture |
|---|:---:|---|
| Internet Explorer (retiré de Windows 11, hors CIS) | 133 | Risque faible |
| Device Guard / VBS | 7 | Limite de la plateforme virtuelle |
| Contrôles propres à un domaine (KDC, Kerberos, LAPS DSRM) | 12 | Sans objet sur un poste isolé |
| Contradictions CIS / Microsoft (MAPS, LSASS) | quelques-uns | Choix documentés |
| Réglages plus stricts que Microsoft | plusieurs | Élévation par mot de passe, SMB 3.1.1, audit succès et échecs |
| Écarts mineurs réels | quelques-uns | Règles ASR, tâche Xbox, version maximale de SMB (R11) |

![Écarts de la baseline 25H2](captures/05-baseline-microsoft-25h2/02-ecarts-baseline-25h2.png)

**Recoupement avec la baseline Microsoft 26H2 (Policy Analyzer).** La baseline officielle Windows 11 v26H2, de même version que le poste, a été comparée à l'état effectif de la machine au moyen de Microsoft Policy Analyzer. Le script d'installation de la baseline n'a pas été exécuté : il aurait écrasé la configuration auditée.

![Policy Analyzer : 426 réglages comparés](captures/05-baseline-microsoft-26h2/01-policy-analyzer-426-reglages.png)

| ![426 réglages : 199 identiques, 227 différents](captures/05-baseline-microsoft-26h2/02-comparaison-199-identiques.png) | ![205 non configurés, 22 valeurs différentes](captures/05-baseline-microsoft-26h2/03-ecarts-valeur-differente.png) |
|:---:|:---:|
| *426 réglages comparés : 199 identiques, 227 différents* | *205 réglages non posés par stratégie, 22 valeurs différentes* |

Sur les 22 valeurs différentes, la majorité est **plus stricte** que Microsoft (audit en succès et en échec, verrouillage 5/15/15, SMB 3.1.1). Les réglages non configurés relèvent surtout d'Internet Explorer, de Device Guard et du domaine, ou sont appliqués hors stratégie (préférences Defender). L'écart le plus significatif a été corrigé après sauvegarde de la clé : `TypeOfAdminApprovalMode = 2`, qui active **Administrator protection** (section 4.2).

![TypeOfAdminApprovalMode appliqué à 2](captures/05-baseline-microsoft-26h2/04-administrator-protection-appliquee.png)

### 4.7 BitLocker : un arbitrage entre protection effective et conformité

Les **40 règles de stratégie BitLocker** sont conformes, et le disque système est chiffré (XTS-AES 128, 100 %). La **protection n'est toutefois pas active**, faute de protecteur de démarrage utilisable.

**Première tentative : protecteur TPM.** Le TPM 2.0 est présent et opérationnel, mais l'état de liaison PCR7 est « Binding Not Possible » ; l'ajout du protecteur échoue (`0xc0310116`, valeurs PCR non conformes au journal TCG), y compris avec un profil de validation sans PCR 7. Il s'agit d'une limite de la plateforme VirtualBox, et non d'une erreur de configuration.

| | |
|:---:|:---:|
| ![État initial](captures/06-bitlocker/01-etat-initial.png) | ![TPM et PCR7](captures/06-bitlocker/02-tpm-pcr7.png) |
| *Disque chiffré, aucun protecteur, protection désactivée* | *TPM présent et prêt, liaison PCR7 impossible* |

![Échec du profil TPM](captures/06-bitlocker/03-echec-profil-tpm.png)

**Seconde tentative : clé de démarrage USB sans TPM.** Après un instantané et une sauvegarde de la stratégie, BitLocker a été temporairement autorisé sans TPM (`EnableBDEWithNoTPM = 1`), ce qui contredit le contrôle CIS **18.10.10.2.14**. L'ajout de la clé échoue alors avec le code `0x8031005e` : sans TPM, une clé de démarrage est une clé externe, interdite par le contrôle CIS **18.10.10.2.6** (`OSRecoveryKey = 0`). Le contrôle 18.10.10.3.14 place en outre en lecture seule toute clé USB non chiffrée.

| | |
|:---:|:---:|
| ![Stratégie FVE](captures/06-bitlocker/04-strategie-fve-et-etat.png) | ![Autorisation temporaire sans TPM](captures/06-bitlocker/05-strategie-sans-tpm-temporaire.png) |
| *Stratégie FVE initiale, conforme au CIS* | *Autorisation temporaire sans TPM* |
| ![Clé USB en lecture seule](captures/06-bitlocker/06-cle-usb-lecture-seule.png) | ![Erreur 0x8031005e](captures/06-bitlocker/07-erreur-0x8031005e.png) |
| *Clé USB en lecture seule tant qu'elle n'est pas chiffrée* | *Refus : la stratégie interdit la clé externe* |

**Décision.** Protéger le disque de cette machine virtuelle aurait coûté deux contrôles CIS (616/647). La décision a été d'**annuler et de conserver la conformité** ; le retour arrière a été vérifié (stratégie réimportée depuis la sauvegarde, état BitLocker identique, disque USB retiré).

![État final après retour arrière](captures/06-bitlocker/08-etat-final.png)

*État final : stratégie restaurée (`EnableBDEWithNoTPM = 0`, `OSRecoveryKey = 0`), disque chiffré, protection désactivée.*

> **Constat d'audit.** Une règle écrite n'est pas un disque protégé. Le risque résiduel (lecture hors ligne du disque) est accepté pour la seule machine de laboratoire ; l'activation effective doit être validée sur un poste physique (recommandation R2).

---

## 5. Tests d'attaque

Les scénarios ont été exécutés depuis le compte standard `testeur`. Aucun outil de vol d'identifiants n'a été lancé : la protection de LSASS est démontrée par son état.

| # | Attaque simulée | Contrôle éprouvé | Verdict | Preuve |
|:---:|---|---|:---:|---|
| 1 | Force brute sur `testeur` (6 essais, seuil 5) | Verrouillage de compte | **Bloqué** | Erreurs 1326 puis 1909 au 6e essai |
| 2 | Même attaque, vue de la défense | Journalisation | **Détecté** | 6 événements 4625, 1 événement 4740 |
| 3 | Exécution depuis `C:\Users\Public` | AppLocker | **Bloqué** | « This program is blocked by group policy » |
| 4 | Élévation depuis un compte standard | UAC | **Bloqué** | Même message (cause exacte non isolée) |
| 5 | Protocoles hérités | Réseau | **Bloqué** | SMBv1 désactivé, LLMNR 0, NTLM niveau 5, NetBIOS 0 |
| 6 | Vol d'identifiants en mémoire | LSASS, WDigest | **Protégé** | `RunAsPPL = 2`, WDigest 0, Wininit 12 « protected process » |

**Tests 1 et 2 : force brute et détection.** Au sixième essai, l'erreur 1909 signale le verrouillage ; le compte apparaît « Locked » et le journal Sécurité contient les événements 4625 (échecs d'ouverture de session) et 4740 (verrouillage).

![Force brute bloquée et détectée](captures/07-tests-attaque/01-force-brute-verrouillage.png)

| ![Exécution bloquée par AppLocker](captures/07-tests-attaque/02-applocker-execution-bloquee.png) | ![Élévation bloquée](captures/07-tests-attaque/03-elevation-bloquee.png) |
|:---:|:---:|
| *Test 3 : exécution depuis `C:\Users\Public` bloquée* | *Test 4 : élévation depuis `testeur` bloquée* |

Les tests 5 et 6 s'appuient sur la relecture « Réseau et identité système » de la section 4.2.

> **Nuance.** *Détecté* ne signifie pas *alerté* : les événements sont conservés dans le journal local, mais aucune supervision ne les exploite en temps réel (recommandation R1).

---

## 6. Registre des exceptions

Les **29 contrôles non conformes** se répartissent en 21 exceptions et 8 limites de plateforme. Les niveaux de risque sont des propositions de l'auditeur, à valider par le propriétaire du risque.

| Catégorie | Nombre | Exemples |
|---|:---:|---|
| Non applicable ou faux positif | 4 | Service Computer Browser supprimé de Windows 11, rôles Hyper-V et Application Guard absents |
| Exceptions justifiées | 15 | Microsoft Store (mises à jour des applications), IPv6 (désactivation non supportée), service Serveur (partage), NetBIOS plus strict que le CIS |
| Exceptions provisoires | 2 | Kerberos AES seul, chiffrement SMB client : à rouvrir avec le laboratoire Active Directory |
| Limites de plateforme | 8 | Device Guard (7 réglages), LSASS avec verrou UEFI |

Le détail complet (identifiant CIS, justification, risque résiduel, contrôle compensatoire) figure dans le [rapport d'audit](docs/RAPPORT_GRC_Windows11.md#6-registre-des-exceptions-et-des-risques-acceptés).

---

## 7. Correspondance avec les référentiels

Correspondance indicative : les rapprochements ISO/IEC 27001 et NIST sont proposés par l'auditeur ; les mesures ANSSI proviennent du Guide d'hygiène informatique.

| Domaine | ISO/IEC 27001:2022 | NIST SP 800-53 rév. 5 | ANSSI (Guide d'hygiène) |
|---|---|---|---|
| Mots de passe et verrouillage | A.5.17, A.8.5 | IA-5, AC-7 | Mesures 10 et 11 |
| Journalisation et audit | A.8.15, A.8.16 | AU-2, AU-12 | Section IX |
| Réseau, protocoles hérités | A.8.20, A.8.21 | CM-7, SC-8 | Section V |
| Defender / ASR | A.8.7 | SI-3 | Mesure 14 |
| AppLocker | A.8.19 | CM-7, CM-11 | Mesure 14 |
| UAC, droits, LSA | A.5.15, A.5.18, A.8.2 | AC-6, IA-5 | Mesure 29 |
| Configuration générale | A.8.9 | CM-6 | Mesures 14 et 16 |
| Mises à jour | A.8.8 | SI-2 | Mesure 34 |
| BitLocker, supports amovibles | A.8.24 | SC-28 | Mesure 15 |
| Audit et ré-audit | A.5.36, A.8.9 | CA-2, CA-7 | Mesure 38 |

---

## 8. Recommandations

| # | Recommandation | Priorité |
|:---:|---|:---:|
| R1 | Centraliser les événements 4625 et 4740 dans un SIEM avec alerte | Haute |
| R2 | Activer la protection BitLocker (TPM et récupération) sur poste physique, clé de récupération hors du poste | Haute |
| R3 | Rejouer les limites de plateforme (Device Guard, LSASS verrouillé) sur poste physique | Moyenne |
| R4 | Rouvrir les deux exceptions provisoires avec le laboratoire Active Directory | Moyenne |
| R5 | Adopter la liste CIS correspondant à la 26H2 dès sa disponibilité (benchmark 5.1.1) | Moyenne |
| R6 | Revoir le registre des exceptions à échéance fixe (tous les six mois) | Basse |
| R7 | Fin de laboratoire : désactiver le compte `testeur` et renouveler le mot de passe administrateur | Haute |
| R8 | Rejouer les tests d'usage SMB et RDP à travers le réseau | Basse |
| R9 | Obtenir le score officiel avec CIS-CAT Lite et le comparer au 618/647 | Moyenne |
| R10 | Imposer la section utilisateur du CIS par GPO de domaine ou Intune | Moyenne |
| R11 | Étudier les écarts mineurs de la baseline Microsoft 25H2 (ASR PSExec/WMI en audit, rançongiciels) | Basse |
| R12 | Dimensionner la mémoire de l'hôte de virtualisation (incident 0xEF) | Basse |

---

## 9. Limites et transparence

- **Version du référentiel** : la liste CIS employée vise la 24H2, alors que le poste est passé en 26H2 en cours de laboratoire ; la baseline Microsoft 25H2 a servi de contre-mesure.
- **Outil non officiel** : HardeningKitty n'est pas l'outil du CIS ; l'évaluation officielle CIS-CAT reste à conduire (R9).
- **Mesure de configuration** : la lecture des paramètres ne prouve pas à elle seule le comportement, d'où les tests des sections 4.3 et 5.
- **Poste isolé** : les contrôles propres à Active Directory sont préparés mais sans effet ici.
- **Corrections en cours de route**, consignées dans le journal : annonces de comptage rectifiées par la mesure (lots 15 et 18) ; double écriture d'un même rapport ayant faussé un résultat, d'où la règle d'un fichier neuf par mesure ; section utilisateur du CIS initialement omise ; première mesure utilisateur trompeuse (section 4.5) ; effacement accidentel de réglages Defender par `New-Item -Force`, détecté par la mesure et corrigé par réimport de la sauvegarde.
- **Données sensibles** : la clé de récupération BitLocker et le secret d'administration du TPM ne figurent dans aucun document ni aucune capture de ce dépôt.

---

## 10. Organisation du dépôt

```text
.
├── README.md
├── docs/
│   ├── RAPPORT_GRC_Windows11.md      Rapport d'audit (version 3)
│   ├── RAPPORT_GRC_Windows11.docx    Rapport d'audit, format Word
│   ├── JOURNAL_Hardening_Windows.md  Journal technique : commandes, décisions, corrections
│   └── GUIDE_LAB_01_Windows.md       Guide de mise en place du laboratoire
├── scripts/
│   ├── cis-user-apply.ps1            Section utilisateur CIS via LGPO (sauvegarde, application, mesure)
│   ├── cis-user-profils.ps1          Écriture et relecture des 13 valeurs dans chaque profil local
│   ├── mesures-finales.ps1           Trois audits HardeningKitty et synthèse
│   └── bitlocker-cle-usb.ps1         Seconde tentative BitLocker (clé de démarrage USB)
├── resultats/
│   ├── final_cis24h2_machine_*.csv   Mesure finale CIS machine (618/647)
│   ├── final_msft25h2_machine_*.csv  Mesure finale baseline Microsoft machine (265/438)
│   ├── final_msft25h2_user_*.csv     Mesure finale baseline Microsoft utilisateur (2/5)
│   ├── synthese_mesures_*.csv        Synthèse des trois mesures
│   ├── apres_user.csv                Mesure de la section utilisateur CIS
│   └── cis-user-lgpo.txt             Fichier LGPO généré pour la section utilisateur
└── captures/
    ├── 00-etat-initial/
    ├── 01-durcissement-machine/
    ├── 02-tests-usage/
    ├── 03-incident-0xEF/
    ├── 04-cis-section-utilisateur/
    ├── 05-baseline-microsoft-25h2/
    ├── 05-baseline-microsoft-26h2/
    ├── 06-bitlocker/
    └── 07-tests-attaque/
```

---

## 11. Reproduire les mesures

Les commandes suivantes s'exécutent dans une console PowerShell **élevée** de la machine auditée, depuis le dossier de HardeningKitty v0.9.4 (dont l'intégrité doit être vérifiée au préalable).

```powershell
Import-Module .\HardeningKitty.psm1

# Mesure CIS de la configuration machine, dans un fichier neuf
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
Invoke-HardeningKitty -Mode Audit -Log -Report `
    -FileFindingList .\lists\finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv `
    -ReportFile "C:\Audit\02-hardening\final_cis24h2_machine_$stamp.csv"

# Contre-mesure avec la baseline Microsoft 25H2
Invoke-HardeningKitty -Mode Audit -Log -Report `
    -FileFindingList .\lists\finding_list_msft_security_baseline_windows_11_25h2_machine.csv `
    -ReportFile "C:\Audit\02-hardening\final_msft25h2_machine_$stamp.csv"
```

La section utilisateur doit être mesurée **dans la session de l'utilisateur concerné**, et non depuis une console élevée, qui lit le profil du compte d'élévation (voir la section 4.5).

---

<div align="center">

*Laboratoire pédagogique d'audit et de durcissement. Les configurations décrites ici ont été éprouvées sur une machine virtuelle isolée ; toute transposition en production suppose une analyse de risques et une validation préalables.*

</div>
