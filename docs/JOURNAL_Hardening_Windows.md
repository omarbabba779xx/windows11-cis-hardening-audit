# Journal du hardening Windows 11 (HARD-WIN11)

Ce journal reprend, dans l'ordre, ce qui a été appliqué. Les commandes sont réécrites
une par ligne et commentées, pour pouvoir être relues et comprises.
Les preuves sont dans C:\Audit (dans la VM) et dans vos captures.

Mesures HardeningKitty (liste CIS Windows 11 Enterprise 24H2, 647 contrôles) :
- Départ (baseline) : score 3,29 - 165 conformes
- Après les lots 1 à 3 : score 3,40 - 189 conformes
- Après les lots 1 à 5 : score 3,59 - 222 conformes

---------------------------------------------------------------------------

## Phase 1 - Baseline (état AVANT)

Dossier de preuves : C:\Audit\01-baseline

    systeminfo > systeminfo.txt
        # Version de Windows, correctifs, matériel.

    Get-LocalUser | Format-Table Name,Enabled,PasswordRequired,PasswordLastSet > comptes.txt
        # Comptes locaux et leur politique de mot de passe.

    netstat -ano > ports.txt
        # Ports en écoute = surface d'attaque réseau.

    Get-NetFirewallProfile | Format-Table Name,Enabled > pare-feu.txt
        # État du pare-feu sur les 3 profils.

    net share > partages.txt
        # Partages réseau ouverts (C$ et ADMIN$ sont normaux).

    Get-Service | Where-Object Status -eq Running | Sort-Object Name | Format-Table Name,DisplayName > services-actifs.txt
        # Services qui tournent.

    Get-MpComputerStatus | Format-List AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureLastUpdated > defender.txt
        # État de Defender.

    Get-WindowsOptionalFeature -Online | Where-Object State -eq Enabled | Format-Table FeatureName > fonctionnalites.txt
        # Fonctionnalités Windows activées (demande les droits administrateur).

Mesure du score initial :

    Import-Module .\HardeningKitty.psd1
    Invoke-HardeningKitty -Mode Audit -FileFindingList .\lists\finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv -Report -ReportFile C:\Audit\01-baseline\hardeningkitty_avant.csv
        # -Mode Audit : lit la configuration, ne modifie rien.
        # Résultat : score 3,29 ; 647 contrôles ; 165 conformes.

Outil téléchargé depuis le dépôt officiel GitHub (scipag/HardeningKitty, tag v.0.9.4).
Empreinte SHA256 : CB1B9E8EC531DE2E22F5DC0D178059E4A4836B54935DCD856EF4414A7FFDC14D

---------------------------------------------------------------------------

## Lot 1 - Identité : mots de passe et verrouillage

    net accounts /minpwlen:14        # longueur minimale 14 caractères
    net accounts /minpwage:1         # âge minimal 1 jour (évite de contourner l'historique)
    net accounts /uniquepw:24        # mémorise les 24 derniers mots de passe
    net accounts /lockoutthreshold:5 # verrouille après 5 échecs
    net accounts /lockoutduration:15 # verrouillage pendant 15 minutes
    net accounts /lockoutwindow:15   # fenêtre de comptage des échecs : 15 minutes

Avant : longueur 0, historique aucun, seuil 10. Après : 14 / 24 / 5.
Preuves : C:\Audit\02-hardening\identite-avant.txt et identite-apres.txt

---------------------------------------------------------------------------

## Lot 2 - Réseau

    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        # Désactive SMBv1 (EternalBlue / WannaCry).
        # Constat : déjà désactivé par défaut sur Windows 11 24H2.

    Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
    Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
        # Exige la signature SMB (contre le relais d'authentification).
        # Constat : déjà actif par défaut sur 24H2, maintenant imposé par configuration.

    Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa LmCompatibilityLevel 5 -Type DWord
        # Niveau LAN Manager 5 : refuse LM et NTLMv1. Avant : valeur absente (défaut 3).

    Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0 -Type DWord
        # Désactive LLMNR (usurpation de noms, outil Responder).

    NetbiosOptions = 2 sur chaque interface (clé NetBT\Parameters\Interfaces)
        # Désactive NetBIOS sur TCP/IP.

    DisableIPSourceRouting = 2 (Tcpip et Tcpip6), EnableICMPRedirect = 0
        # Évite le routage par la source et les redirections ICMP.

Preuves : C:\Audit\02-hardening\reseau-avant.txt et reseau-apres.txt
Un redémarrage est nécessaire pour LLMNR et NetBIOS.

---------------------------------------------------------------------------

## Lot 3 - Journalisation

    auditpol /get /category:* > audit-avant.txt
    auditpol /set /subcategory:"Logon" /success:enable /failure:enable
        # Répété pour 14 sous-catégories : ouvertures de session, verrouillages,
        # création de processus, comptes, groupes, stratégie d'audit, privilèges,
        # intégrité système, identifiants, supports amovibles.
    auditpol /get /category:* > audit-apres.txt
        # 24 lignes modifiées.

    ProcessCreationIncludeCmdLine_Enabled = 1
        # Enregistre la ligne de commande dans les événements de création de processus.

    EnableScriptBlockLogging = 1 et EnableModuleLogging = 1 (clés PowerShell)
        # Journalise ce que font les scripts PowerShell, même obfusqués.

    wevtutil sl Security /ms:201326592
        # Journal de sécurité porté à 192 Mo. Preuve : maxSize: 201326592.

---------------------------------------------------------------------------

## Lot 4 - Protection du poste (Defender et règles ASR)

    Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -CloudBlockLevel High
        # Protection cloud avancée et niveau de blocage élevé.

    Set-MpPreference -PUAProtection Enabled -EnableNetworkProtection Enabled
        # Bloque les applications indésirables et les domaines malveillants.

    Set-MpPreference -EnableControlledFolderAccess AuditMode
        # Accès contrôlé aux dossiers en audit (anti-rançongiciel, sans blocage).

    Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions 1
        # 13 règles ASR en blocage (action 1) : LSASS, rançongiciel, courriel, Office, scripts,
        # JS/VBS, Adobe, pilotes vulnérables, WMI, macros Win32, USB.
        # 2 règles en audit (action 2) : PsExec/WMI et fichiers rares.

Preuves : defender-avant.txt, defender-apres.txt, asr-regles.txt ; TamperProtected = True.

---------------------------------------------------------------------------

## Lot 5 - Surface d'attaque

    Set-Service <nom> -StartupType Disabled ; Stop-Service <nom> -Force
        # Services désactivés : XblAuthManager, XblGameSave, XboxNetApiSvc, XboxGipSvc,
        # Spooler, RemoteRegistry, SSDPSRV, upnphost, lfsvc, MapsBroker.

    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
        # Retire le composant SMBv1. Vérifié : State = Disabled.
        # PowerShell 2.0 : composant absent sur Windows 11 24H2 (rien à retirer).

    NoDriveTypeAutoRun = 255 et NoAutorun = 1
        # Désactive AutoRun / AutoPlay.

    HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings : Enabled = 0
        # Désactive Windows Script Host (.vbs, .js). Vérifié : Enabled 0.

    fAllowToGetHelp = 0 et fDenyTSConnections = 1
        # Pas d'assistance à distance, pas de bureau à distance. Vérifié : fDenyTSConnections = 1.

Preuves : surface-avant.txt, surface-apres.txt.

---------------------------------------------------------------------------

## Lot 6 - Contrôle des applications (AppLocker), étape AUDIT

    sc.exe config appidsvc start= auto
    Start-Service AppIDSvc
        # Service "Identité de l'application" : sans lui, AppLocker n'a aucun effet.
        # Vérifié : AppIDSvc Running / Automatic.

    secpol.msc
        # Stratégies de contrôle de l'application > AppLocker > Propriétés > onglet Enforcement :
        # Executable, Windows Installer, Script, Packaged app = Configured + "Audit only".
        # Puis, pour chaque catégorie : clic droit > "Create Default Rules"
        # (3 règles Exe, 3 Msi, 3 Script, 1 Appx).

    ([xml](Get-AppLockerPolicy -Effective -Xml)).AppLockerPolicy.RuleCollection | Format-Table Type,EnforcementMode -AutoSize
        # Résultat : Appx, Exe, Msi, Script = AuditOnly ; Dll = NotConfigured.
        # Choix assumé : contrôle des DLL non activé (impact sur les performances).

    Get-AppLockerPolicy -Effective | Test-AppLockerPolicy -Path <fichier> -User Everyone
        # Simule la politique pour un utilisateur standard : DeniedByDefault pour Downloads\test.exe.

Test avec un utilisateur standard :

    net user testeur * /add                       # compte de test (mot de passe >= 14 caractères, lot 1)
    Copy-Item C:\Windows\System32\whoami.exe C:\Users\Public\test2.exe
    runas /user:testeur "cmd.exe /k C:\Users\Public\test2.exe"
    Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' | Where-Object Id -eq 8003 | Select-Object -First 2 | Format-List TimeCreated,Message

Résultat : événement 8003 pour C:\USERS\PUBLIC\TEST2.EXE ("allowed to run but would have been
prevented from running if the AppLocker policy were enforced").

Observation à documenter : un programme copié dans Downloads et lancé par le compte administrateur
`omar` (fenêtre sans élévation) a produit un événement 8002 "autorisé", alors que la simulation pour
un utilisateur standard donne DeniedByDefault. Cause non vérifiée : probablement la règle par défaut
"Administrators : tous les fichiers". Le test fiable se fait avec un utilisateur standard.

---------------------------------------------------------------------------

## Lot 6 (suite) - AppLocker en BLOCAGE

    secpol.msc > AppLocker > Properties > Enforcement : "Enforce rules" pour les 4 catégories
        # Vérifié : Appx, Exe, Msi, Script = Enabled ; Dll = NotConfigured.

    runas /user:testeur "cmd.exe /k C:\Users\Public\test2.exe"
        # Résultat : "This program is blocked by group policy."

    Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' | Where-Object Id -eq 8004 | Select-Object -First 1 | Format-List TimeCreated,Message
        # Événement 8004 (10:17:13) : C:\USERS\PUBLIC\TEST2.EXE was prevented from running.

Chaîne de preuves du lot : 8003 (audit) -> mode Enforce -> écran de blocage -> 8004 (traçabilité).

Nettoyage du test :

    Remove-Item C:\Users\Public\test2.exe
    Remove-Item $env:USERPROFILE\Downloads\test.exe
        # Le compte `testeur` est conservé pour les tests de la phase 3.

---------------------------------------------------------------------------

Mesure après lot 6 : score 3,59 - 222 conformes (inchangé : AppLocker n'est presque pas mesuré par la liste CIS).

---------------------------------------------------------------------------

## Lot 7 - Identité : LSA Protection, WDigest, UAC

    reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL
        # Résultat : 0x2 -> LSA Protection déjà active par défaut (Windows 11 24H2, sans verrou UEFI).

    Get-WinEvent -FilterHashtable @{LogName='System'; Id=12} -MaxEvents 30 | Where-Object Message -like '*protected*'
        # Preuve de l'état effectif : "LSASS.exe was started as a protected process with level: 4."

    reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f
        # WDigest : valeur absente avant (défaut désactivé), maintenant écrite explicitement.

    Get-LocalUser Administrator | Format-Table Name,Enabled
        # Compte Administrator intégré : déjà désactivé (conforme par défaut).

    reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 2 /f
        # UAC administrateur : de 5 (confirmation simple) à 2 (confirmation sur le bureau sécurisé).

    reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorUser /t REG_DWORD /d 0 /f
        # UAC utilisateur standard : élévation refusée automatiquement.

    reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v FilterAdministratorToken /t REG_DWORD /d 1 /f
        # Le compte administrateur intégré est lui aussi soumis au mode d'approbation.

Constat à retenir : plusieurs contrôles étaient déjà conformes par défaut (LSA Protection, WDigest,
SMBv1, signature SMB, compte Administrator désactivé). Seule leur configuration explicite manquait.

---------------------------------------------------------------------------

Mesure après lot 7 : score 3,61 - 225 conformes (647 contrôles).

---------------------------------------------------------------------------

## Lot 8 - Pare-feu Windows

    Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction,LogBlocked,LogAllowed,LogMaxSizeKilobytes -AutoSize
        # Avant : Enabled True, DefaultInboundAction NotConfigured, journal False/False, 4096.

    foreach ($p in 'Domain','Private','Public') { Set-NetFirewallProfile -Profile $p -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384 -LogFileName "%SystemRoot%\System32\logfiles\firewall\$($p.ToLower())fw.log" }
        # Pare-feu actif, entrant bloqué par défaut, sortant autorisé, journalisation des refus
        # et des connexions autorisées, journal de 16 Mo par profil.

    Get-NetFirewallProfile | Format-Table ...
        # Après : Block / True / True / 16384 sur les 3 profils.

    Get-ChildItem C:\Windows\System32\logfiles\firewall | Format-Table Name,Length,LastWriteTime
        # domainfw.log et privatefw.log créés (212 octets = en-tête, pas encore de trafic inscrit).

Exception notée : "appliquer les règles de pare-feu locales = Non" sur le profil public (CIS) non
appliquée, risque de désactiver des règles de base de Windows ; à examiner.

Mesure après le lot 8 (configuration locale seulement) : score 3,61 - 225 conformes (aucun gain).

### Lot 8 bis - Pare-feu imposé par STRATÉGIE

Constat : HardeningKitty lit les clés HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall, pas la
configuration locale du pare-feu. Vérifié : reg query ...\WindowsFirewall\DomainProfile -> clé absente.

    foreach ($p in 'Domain','Private','Public') { Set-NetFirewallProfile -PolicyStore localhost -Profile $p -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384 -LogFileName "%SystemRoot%\System32\logfiles\firewall\$($p.ToLower())fw.log" }
        # -PolicyStore localhost : écrit dans la stratégie de groupe locale (Registry.pol).

    gpupdate /force
        # Les clés du registre ne se remplissent qu'après l'application de la stratégie.

    reg query HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile
        # Après : EnableFirewall 0x1, DefaultInboundAction 0x1 (Block), DefaultOutboundAction 0x0 (Allow).

Mesure après le lot 8 bis : score 3,69 - 240 conformes (+15), Low 24, Medium 383.

Leçon d'audit : "configuré" (état local) n'est pas "imposé par politique" (clés Policies). Un réglage
fait en local peut être modifié sans trace de politique ; l'auditeur veut la stratégie.

### Lot 8 ter - Pare-feu : écarts restants (notifications)

Liste des écarts restants (rapport lot8_policy) : 9.1.3, 9.2.3, 9.3.3 "Display a notification"
(Domain, Private, Public) : actuel 0, recommandé 1. La valeur 1 = ne PAS afficher de notification
(éviter qu'un utilisateur autorise une application sans décision de l'administrateur).

    foreach ($p in 'Domain','Private','Public') { Set-NetFirewallProfile -PolicyStore localhost -Profile $p -NotifyOnListen False }
    gpupdate /force
    reg query HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile /v DisableNotifications
        # Vérifié : 0x1.

Mesure : score 3,7 - 243 conformes (+3), Low 21, Medium 383.

Preuve de clôture de la famille :

    Import-Csv ...hardeningkitty_apres_lot8_final.csv | Where-Object {$_.Category -eq 'Windows Firewall' -and $_.TestResult -ne 'Passed'} | Measure-Object
        # Count : 0 -> famille "Windows Firewall" entièrement conforme.

Note : l'exception "règles locales sur le profil public" notée plus haut ne figure pas parmi les
écarts de cette liste ; elle n'est donc pas à traiter pour cette mesure.

---------------------------------------------------------------------------

## Lot 9 - Audit avancé : sous-catégories restantes

Constat : sur 27 écarts au départ, 17 avaient été corrigés par les auditpol du lot 3 -> HardeningKitty
lit bien ce qu'écrit auditpol. Restaient 10 sous-catégories sans audit.

    # Réussites + échecs
    foreach ($s in 'Application Group Management','File Share','Other Object Access Events','MPSSVC Rule-Level Policy Change','IPsec Driver') { auditpol /set /subcategory:"$s" /success:enable /failure:enable }

    # Réussites seulement
    foreach ($s in 'Plug and Play Events','Group Membership','Authorization Policy Change') { auditpol /set /subcategory:"$s" /success:enable }

    # Échecs seulement
    foreach ($s in 'Detailed File Share','Other Policy Change Events') { auditpol /set /subcategory:"$s" /failure:enable }

Utilité (questions d'enquête) : quel appareil a été branché, qui a changé l'appartenance à un groupe,
qui a accédé à un partage, qui a modifié le pare-feu.

Mesure : score 3,74 - 253 conformes (+10), Low 11, Medium 383.
Preuve de clôture : Count = 0 pour la famille "Advanced Audit Policy Configuration".

Progression : 3,29 (165) -> 3,40 (189) -> 3,59 (222) -> 3,61 (225) -> 3,69 (240) -> 3,70 (243) -> 3,74 (253).

---------------------------------------------------------------------------

## Lot 10 - Droits utilisateurs (User Rights Assignment)

Point de retour (avant toute modification) :

    secedit /export /cfg C:\Audit\02-hardening\droits-avant.inf /areas USER_RIGHTS

Fichier de configuration (SID, indépendants de la langue) : C:\Audit\02-hardening\droits-lot10.inf
    SeNetworkLogonRight = Remote Desktop Users, Administrators        (retire Everyone, Backup Operators)
    SeInteractiveLogonRight = Users, Administrators                   (retire Guest, Backup Operators)
    SeBackupPrivilege, SeRestorePrivilege, SeBatchLogonRight = Administrators
    SeShutdownPrivilege = Users, Administrators
    SeDenyBatchLogonRight, SeDenyServiceLogonRight, SeDenyInteractiveLogonRight = Guests
    SeDenyRemoteInteractiveLogonRight = Guests, Local account
    SID : 544 Administrators, 545 Users, 546 Guests, 555 Remote Desktop Users, S-1-5-113 Local account.

    secedit /configure /db C:\Audit\02-hardening\droits.sdb /cfg C:\Audit\02-hardening\droits-lot10.inf /areas USER_RIGHTS

Incident noté : la commande de retour en arrière (droits-avant.inf) a été exécutée par erreur après
l'application, ce qui a annulé le durcissement. L'application a été refaite. Effet de bord utile :
le point de restauration est prouvé fonctionnel.

Vérification de l'état effectif :

    secedit /export /cfg C:\Audit\02-hardening\droits-apres.inf /areas USER_RIGHTS
    Select-String droits-apres.inf -Pattern 'SeNetworkLogonRight|SeInteractiveLogonRight|SeDenyInteractiveLogonRight'
        # SeNetworkLogonRight = 544,555 ; SeInteractiveLogonRight = 544,545 ; SeDenyInteractiveLogonRight = 546.

Mesure : score 3,8 - 263 conformes (+10), Low 11, Medium 373.

Exceptions documentées (7 droits non appliqués, décision justifiée) :
- 2.2.14.2 Liens symboliques (Hyper-V) : Hyper-V non installé, groupe recommandé inexistant.
- 2.2.16 Refuser l'accès réseau : ajouter "Local account" bloquerait les connexions réseau par compte local ;
  à reconsidérer au lab Active Directory (comptes de domaine).
- 2.2.23 Générer des audits, 2.2.24 Usurper un client : listes actuelles à examiner avant modification.
- 2.2.29.1 à 2.2.29.3 Ouvrir une session en tant que service : retirer des comptes casse des services Windows.

Progression : 3,29 (165) -> ... -> 3,74 (253) -> 3,80 (263).

---------------------------------------------------------------------------

## Lot 11 - Options de sécurité (Security Options)

21 écarts relevés (rapport apres_droits). Triés en 4 groupes.

Groupe A - registre (15 réglages) :
    AddPrinterDrivers=1 (Print\Providers\LanMan Print Services\Servers)
    Winlogon : CachedLogonsCount="4", ScRemoveOption="1"
    LanmanServer\Parameters : EnableSecuritySignature=1, SMBServerNameHardeningLevel=1, EnableForcedLogOff=1
    Lsa : RestrictAnonymous=1, DisableDomainCreds=1, RestrictRemoteSAM="O:BAG:BAD:(A;;RC;;;BA)", UseMachineId=1
    Lsa\pku2u : AllowOnlineID=0
    Lsa\MSV1_0 : NTLMMinClientSec=537395200, NTLMMinServerSec=537395200,
                 AuditReceivingNTLMTraffic=2, RestrictSendingNTLMTraffic=1 (audit, pas de blocage)
    # Écriture : reg add "<clé>" /v <nom> /t REG_DWORD|REG_SZ /d <valeur> /f

Groupe B - bannière légale et comptes intégrés :
    Policies\System : legalnoticecaption="Avertissement", legalnoticetext="Systeme reserve aux usages autorises..."
    Rename-LocalUser -Name Administrator -NewName adm-integre
    Rename-LocalUser -Name Guest -NewName invite-integre
    # Valeur limitée du renommage (le SID reste identique) ; les deux comptes restent désactivés.

Groupe C - ouverture de session (décision de l'utilisateur : appliquer) :
    Policies\System : DisableCAD=0 (Ctrl+Alt+Suppr obligatoire ; VirtualBox : Ctrl droite + Suppr),
                      DontDisplayLastUserName=1 (nom d'utilisateur à saisir : omar)
    Policies\Microsoft\Cryptography : ForceKeyProtection=1

Erreur corrigée : 2.3.11.6 "Force logoff when logon hours expire" n'est PAS la clé EnableForcedLogOff
(c'est un autre contrôle, 2.3.9.4) ; il se règle dans la base de stratégie de sécurité :
    [System Access] ForceLogoffWhenHourExpire = 1  puis  secedit /configure ... /areas SECURITYPOLICY
    Vérifié : secedit /export -> ForceLogoffWhenHourExpire = 1.

Mesures : après groupes A et B : 3,89 (281) ; après groupe C et correction : 3,91 (285), Low 3, Medium 359.

Exception documentée : 2.3.11.4 (types de chiffrement Kerberos sans RC4) : retirer RC4 côté client peut
casser des connexions à un domaine ; à reconsidérer au lab Active Directory.

Progression : 3,29 (165) -> 3,40 (189) -> 3,59 (222) -> 3,61 (225) -> 3,69 (240) -> 3,70 (243)
-> 3,74 (253) -> 3,80 (263) -> 3,89 (281) -> 3,91 (285).

---------------------------------------------------------------------------

## Lot 12 - Services système (System Services)

Constat : chaque service compte DEUX contrôles (x.1 : valeur Start dans le registre ; x.2 : type de
démarrage vu par Windows). Une seule action (Start = 4) corrige les deux.

    foreach ($s in 'BTAGService','bthserv','Browser','GameInputSvc','lltdsvc','MSiSCSI','wercplsupport','RasAuto','SessionEnv','TermService','UmRdpService','RpcLocator','WerSvc','Wecsvc','WMPNetworkSvc','icssvc','PushToInstall','WinRM') {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$s"
        if (Test-Path $k) { Set-ItemProperty $k -Name Start -Value 4 } else { "absent : $s" }
    }
        # Start = 4 : désactivé (applicable au démarrage suivant pour les services en cours d'exécution).
        # Choix du registre : c'est la valeur lue par HardeningKitty, et cela fonctionne aussi pour les
        # services protégés que Set-Service refuse parfois de modifier.
        # Résultat : "absent : Browser" (service inexistant sur cette version) ; 17 services désactivés.

    Get-Service BTAGService,bthserv,TermService,WinRM,icssvc | Format-Table Name,Status,StartType
        # Vérifié : Stopped / Disabled pour les cinq.

Mesure : score 4,1 - 319 conformes (+34 = 17 services x 2 contrôles), Low 3, Medium 325.

Exceptions documentées (7 lignes restantes) :
- 5.23.1 / 5.23.2 LanmanServer (Serveur) : coupe le partage de fichiers et les partages d'administration,
  nécessaires à certains outils du lab Active Directory.
- 5.34.1 / 5.34.2 WpnService (notifications push) : casse les notifications Windows.
- 5.37.1 / 5.37.2 WinHttpAutoProxySvc : casse la détection automatique du proxy.
- 5.3.2 Browser (Computer Browser) : service absent sur cette version ; le contrôle registre (5.3.1)
  passe, le contrôle de type de démarrage (5.3.2) reste signalé. Non applicable.

Progression : 3,29 (165) -> ... -> 3,91 (285) -> 4,10 (319).

---------------------------------------------------------------------------

## Lot 13 - Petits groupes (7 catégories, 34 contrôles)

Catégories : Account Policies, MS Security Guide, MSS (Legacy), Printers, Control Panel,
Start Menu and Taskbar, Defender Application Guard.

Méthode : liste filtrée des contrôles non conformes de ces 7 catégories (liste-petits-groupes.csv),
sauvegarde de l'état actuel (sauvegarde-petits-groupes.csv), puis application par HardeningKitty
en mode HailMary avec -AllowCustomList (liste dérivée de la liste officielle CIS, donc non vérifiée
par l'outil ; contrôle d'intégrité recommandé : Compare-Object avec la liste officielle).

Mesure : 4,10 (319) -> 4,29 (352 conformes), Low 1, Medium 294, total 647.

Reste 1 contrôle : 1.1.5 "Password must meet complexity requirements" (0, cible 1).
Cause : réglage de la base de stratégie de sécurité (pas une clé de registre), HailMary ne l'atteint pas.

    @'
    [Unicode]
    Unicode=yes
    [Version]
    signature="$CHICAGO$"
    Revision=1
    [System Access]
    PasswordComplexity = 1
    '@ | Set-Content C:\Audit\02-hardening\complexite.inf -Encoding Unicode
    secedit /configure /db C:\Audit\02-hardening\complexite.sdb /cfg C:\Audit\02-hardening\complexite.inf /areas SECURITYPOLICY
        # Résultat : "The task has completed successfully."
    secedit /export /cfg C:\Audit\02-hardening\secpol-apres2.inf /areas SECURITYPOLICY
    Select-String -Path C:\Audit\02-hardening\secpol-apres2.inf -Pattern 'PasswordComplexity|MinimumPasswordLength'
        # Vérifié : MinimumPasswordLength = 14 ; PasswordComplexity = 1.
        # Les mots de passe existants restent valables ; la règle joue au prochain changement
        # (14 caractères minimum, 3 types de caractères sur 4).

Note : les réglages Application Guard sont appliqués alors que la fonctionnalité n'est pas installée
(sans effet, mais conforme à la liste CIS).

Mesure finale (final.csv) : score 4,3 - 353 conformes sur 647, Low 1, Medium 293, High 0. Famille close.

Progression : 3,29 (165) -> ... -> 4,10 (319) -> 4,29 (352) -> 4,3 (353).

---------------------------------------------------------------------------

## Lot 14 - Modèles d'administration : Microsoft Defender Antivirus (31 contrôles)

Constat de départ (final.csv) : 294 contrôles non conformes, dont 279 de modèles d'administration
(Windows Components 178, System 69, Network 32). Le fichier final.csv contenait le rapport en double
(1294 lignes = 647 x 2) : lecture limitée aux 647 premières lignes (Select-Object -First 647).
Les rapports suivants sont écrits dans un fichier neuf.

Pourquoi ces contrôles étaient non conformes : les règles ASR et autres réglages Defender étaient déjà
actifs (lot 4) mais posés par commande locale ; HardeningKitty lit les clés de stratégie (Policies).
Même leçon que le pare-feu : "configuré" n'est pas "imposé par stratégie".

Tri : 14 règles ASR, 5 protection réseau / brute-force / chiffrement distant, 5 analyse, 7 divers.
Aucune exception : tout est sans risque en lab (Office absent, les règles Office ne servent qu'à la conformité).

    $ids = ($r | Select-Object -First 647 | Where-Object { $_.TestResult -ne 'Passed' -and $_.Name -like 'Microsoft Defender Antivirus*' }).ID
    Import-Csv $liste | Where-Object { $ids -contains $_.ID } | Export-Csv C:\Audit\02-hardening\liste-defender.csv -NoTypeInformation
        # 32 lignes pour 31 contrôles non conformes : l'ID 18.10.43.6.1.2.13.1 figure deux fois dans la
        # liste officielle (même règle ASR, pilotes signés vulnérables). Sans risque, conservé.
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-defender.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-defender.csv -SkipRestorePoint
        # Sauvegarde de l'état avant : sauvegarde-defender.csv. -AllowCustomList : liste dérivée de la liste officielle.

Mesure (apres_defender.csv) : score 4,48 - 384 conformes (+31), Low 1, Medium 262, High 0, total 647.

Progression : ... -> 4,3 (353) -> 4,48 (384).

---------------------------------------------------------------------------

## Lot 15 - Modèles d'administration : Windows Update (11 contrôles)

Tri : tout sûr. Mises à jour de fonctionnalités différées de 180 jours (choix CIS), mises à jour QUALITÉ
(correctifs de sécurité) différées de 0 jour, builds Insider désactivées, accès à "Suspendre les mises à jour"
retiré, mises à jour facultatives désactivées.

Amélioration de méthode : extraction de la liste par NOM (et non par ID) pour éviter les identifiants
en double de la liste officielle.

    $r2 = Import-Csv C:\Audit\02-hardening\apres_defender.csv
    $noms = ($r2 | Where-Object { $_.TestResult -ne 'Passed' -and $_.Name -like 'Windows Update*' }).Name
    Import-Csv $liste | Where-Object { $_.Name -in $noms } | Export-Csv C:\Audit\02-hardening\liste-wupdate.csv -NoTypeInformation
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-wupdate.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-wupdate.csv -SkipRestorePoint
        # Sauvegarde avant : sauvegarde-wupdate.csv. Erreur de ma part : annoncé 10 contrôles, il y en avait 11.

Mesure (apres_wupdate.csv) : score 4,54 - 395 conformes (+11), Low 0, Medium 252, High 0, total 647.

Progression : ... -> 4,48 (384) -> 4,54 (395).

---------------------------------------------------------------------------

## Lot 16 - Modèles d'administration : Windows Components, sous-familles restantes (75 contrôles)

Périmètre : Windows Components hors BitLocker (traité avec la couche plateforme), Remote Desktop Session
Host (lot dédié) et Defender / Windows Update (lots 14 et 15). 80 contrôles triés.

Appliqués (75) : App Inventory, App Package Deployment, App Privacy, App runtime, AutoPlay, Biometrics,
Cloud Content, Connect, Credential UI, Data Collection, Delivery Optimization, Event Log Service (tailles de
journaux, Sécurité 196608 Ko), File Explorer, Location, Messaging, Microsoft account, News, OneDrive,
Push To Install, Remote Desktop Client, RSS, Search, KMS, SmartScreen, Widgets, Game Recording, Hello ESS,
Ink, Windows Installer, Logon Options, PowerShell Transcription, Remote Shell, WinRM, Sandbox, Desktop App
Installer (winget désactivé, sans usage dans le lab).

Exceptions documentées (5) :
- 18.10.11.1 Camera : bloque toute caméra ; choix d'usage, aucune caméra dans le lab.
- 18.10.66.1 à 66.4 Store (4 réglages) : désactive le Microsoft Store et ses mises à jour automatiques
  d'applications ; impact d'usage, et la valeur 66.2 (=4) est ambiguë. À revoir.

Points à retenir :
- Microsoft account (42.1) bloque la connexion par compte Microsoft ; le lab utilise des comptes locaux.
- PowerShell Transcription (87.2) écrit les sessions PowerShell en fichiers texte : utile à l'audit.
- Je n'ai pas vu les nombres de contrôle de l'étape 2 (80 / 75) ; confirmés indirectement par la mesure (+75).

    $r3 = Import-Csv C:\Audit\02-hardening\apres_wupdate.csv
    $reste = $r3 | Where-Object { $_.TestResult -ne 'Passed' -and $_.Category -like '*Windows Components' -and $_.Name -notmatch '^(BitLocker|Remote Desktop Session Host)' } | Sort-Object Name
    $noms = ($reste | Where-Object { $_.Name -notmatch '^(Camera|Store):' }).Name
    Import-Csv $liste | Where-Object { $_.Name -in $noms } | Export-Csv C:\Audit\02-hardening\liste-composants.csv -NoTypeInformation
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-composants.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-composants.csv -SkipRestorePoint

Mesure (apres_composants.csv) : score 4,97 - 470 conformes (+75), Low 0, Medium 177, High 0, total 647.

Progression : ... -> 4,54 (395) -> 4,97 (470).

---------------------------------------------------------------------------

## Lot 17 - Modèles d'administration : Network (30 contrôles sur 32)

Note de méthode : HardeningKitty AJOUTE au fichier de rapport existant. Relancer la mesure avec le même
nom de fichier double le rapport (1294 lignes) ; le score affiché reste juste. Règle : un nom de fichier
neuf par mesure, et lecture avec Select-Object -First 647.

Appliqués (30) : mDNS, NetBIOS (réseaux publics), DNS IPv6 par défaut, Fonts, mailslots, audits Lanman
(client et serveur), rate limiter, interdiction des connexions invité non sécurisées (8.4), version minimale
SMB 3.1.1 (client et serveur), Hardened UNC Paths NETLOGON et SYSVOL (Kerberos mutuel, utile pour l'AD),
Peer-to-Peer, Windows Connect Now (7), Connection Manager (2), WLAN, ICS, élévation réseau.

Exceptions documentées (2) :
- 18.6.19.2.1 Disable IPv6 : Microsoft déconseille de le désactiver ; risque de perturber DNS/AD dans le lab.
- 18.6.8.7 Lanman Workstation : Require Encryption : le client refuserait tout partage SMB non chiffré ;
  à valider avec Samba/Linux dans le lab AD avant de l'imposer.
À surveiller : version minimale SMB 3.1.1 vis-à-vis de clients Samba anciens.

    $r4 = Import-Csv C:\Audit\02-hardening\apres_composants.csv | Select-Object -First 647
    $net = $r4 | Where-Object { $_.TestResult -ne 'Passed' -and $_.Category -like '*Network' } | Sort-Object Name
    $noms = ($net | Where-Object { $_.Name -notmatch '^(Disable IPv6|Lanman Workstation: Require Encryption)' }).Name
    Import-Csv $liste | Where-Object { $_.Name -in $noms } | Export-Csv C:\Audit\02-hardening\liste-reseau.csv -NoTypeInformation
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-reseau.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-reseau.csv -SkipRestorePoint

Mesure (apres_reseau.csv) : score 5,15 - 500 conformes (+30), Low 0, Medium 147, High 0, total 647.

Progression : ... -> 4,97 (470) -> 5,15 (500).

---------------------------------------------------------------------------

## Lot 18 - Modèles d'administration : System (61 contrôles sur 69)

Appliqués (61) : sudo, Credentials Delegation, Early Launch Antimalware, Group Policy (retraitement des
stratégies de sécurité), Internet Communication Management (14 réglages), Device Installation, Kernel DMA,
Kerberos (certificat d'appareil), LAPS (8 réglages, prêts pour le lab AD ; sans effet hors domaine),
LSA (pas de SSP personnalisés dans LSASS), Locale, Logon (6), OS Policies, Remote Assistance, RPC
(endpoint mapper authentifié, clients non authentifiés refusés), Sleep (6), Time (NTP), MSDT, PerfTrack,
Advertising ID.

Exceptions provisoires (8) :
- 18.9.5.1 à 18.9.5.7 Device Guard (7 réglages : VBS, Credential Guard, HVCI, Secure Launch, stack protection,
  UEFI MAT, niveau de plateforme) : relèvent de la couche plateforme ; VirtualBox peut ne pas fournir la
  virtualisation requise et Secure Launch peut empêcher le démarrage. À tester séparément.
- 18.9.26.2 LSASS en processus protégé (cible 1) : la valeur 1 pose un VERROU UEFI difficile à retirer.
  La protection est déjà active depuis le lot 7 (RunAsPPL dans le registre local).

Erreur de comptage de ma part : annoncé 9 exceptions / 60 contrôles (Device Guard n'a que 7 réglages) ;
réel 8 exceptions / 61 contrôles. Confirmé par la mesure (+61).

    $r5 = Import-Csv C:\Audit\02-hardening\apres_reseau.csv | Select-Object -First 647
    $sys = $r5 | Where-Object { $_.TestResult -ne 'Passed' -and $_.Category -like '*System' } | Sort-Object Name
    $noms = ($sys | Where-Object { $_.Name -notmatch '^(Device Guard:|Local Security Authority: Configures LSASS)' }).Name
    Import-Csv $liste | Where-Object { $_.Name -in $noms } | Export-Csv C:\Audit\02-hardening\liste-systeme.csv -NoTypeInformation
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-systeme.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-systeme.csv -SkipRestorePoint

Mesure (apres_systeme.csv) : score 5,5 - 561 conformes (+61), Low 0, Medium 86, High 0, total 647.

Progression : ... -> 5,15 (500) -> 5,5 (561).

---------------------------------------------------------------------------

## Incident : mise à jour de fonctionnalités interrompue (06/12/2026)

Contexte : après le lot 18, Windows a lancé une mise à jour de fonctionnalités à l'arrêt de la VM
("Updates are underway", "Customizing features for you"). L'arrêt ACPI a été ignoré pendant la mise à jour ;
à la demande de l'utilisateur, la VM a été COUPÉE de force (VBoxManage controlvm poweroff) vers 64 %.
Aucun snapshot n'existait (choix de l'utilisateur).

Reprise : au redémarrage, Windows a repris la mise à jour (78 %, puis 100 %, deux passes et un redémarrage
automatique) puis est arrivé à l'écran de connexion, sans écran de réparation ni erreur.

Constats :
- Version : CurrentBuild 26300, UBR 9974, DisplayVersion 26H2. Le build passe donc de 24H2 (26100) à 26H2.
  Le filigrane du bureau affichait encore "26100" : il était périmé, la valeur du registre fait foi.
- Limite d'audit : la liste CIS de HardeningKitty est écrite pour 24H2 ; elle reste utilisable sur 26H2.
- Écran de connexion : "Other user" (DontDisplayLastUserName=1, lot 11) ; compte à saisir : omar.
  Bannière légale affichée avant la connexion (contrôle CIS actif après la mise à jour).
- PowerShell : l'exécution de scripts reste désactivée ; elle est levée pour la seule fenêtre en cours :
      Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

Preuve d'intégrité : mesure après la mise à jour (apres_maj26h2.csv) : score 5,5 - 561 conformes,
Medium 86, High 0, total 647 = identique à l'état d'avant la coupure. Aucun réglage n'a été perdu.

Leçon : sur une VM sans snapshot, ne jamais couper l'alimentation pendant une mise à jour de fonctionnalités ;
attendre la fin ou prendre un snapshot avant l'arrêt.

---------------------------------------------------------------------------

## Lot 19 - Modèles d'administration : Remote Desktop Session Host (16 contrôles)

Appliqués (16) : 18.10.57.3.2.1 ; 18.10.57.3.3.1 à 3.3.8 (redirection de lecteurs, presse-papiers, COM,
périphériques, emplacement, LPT, PnP, WebAuthn, SCClipLevel) ; 18.10.57.3.9.1 à 3.9.5 (mot de passe demandé,
chiffrement du trafic RPC, couche de sécurité SSL/TLS, authentification NLA, niveau de chiffrement) ;
18.10.57.3.10.1 et 3.10.2 (délais d'inactivité et de déconnexion).
Aucune exception.

    $r7 = Import-Csv C:\Audit\02-hardening\apres_maj26h2.csv | Select-Object -First 647
    $rds = $r7 | Where-Object { $_.TestResult -ne 'Passed' -and $_.Name -like 'Remote Desktop Session Host*' } | Sort-Object Name
    $noms = $rds.Name        # 16
    Import-Csv $liste | Where-Object { $_.Name -in $noms } | Export-Csv C:\Audit\02-hardening\liste-rds.csv -NoTypeInformation   # 16
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-rds.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-rds.csv -SkipRestorePoint

Mesure (apres_rds.csv) : score 5,59 - 577 conformes (+16), Low 0, Medium 70 (86 -> 70), High 0, total 647.
Prévision (561 + 16 = 577) confirmée.

Progression : ... -> 5,5 (561) -> 5,59 (577).

---------------------------------------------------------------------------

## Lot 20 - Modèles d'administration : BitLocker (40 contrôles de stratégie)

Contexte : TPM présent et prêt (Get-Tpm), Secure Boot actif (Confirm-SecureBootUEFI = True). Snapshot
"02-avant-couche-plateforme" pris avant l'application. Ces 40 réglages (clés HKLM:\Software\Policies\Microsoft\FVE)
décrivent le comportement de BitLocker ; ils ne chiffrent pas le disque tant que BitLocker n'est pas activé.
Répartition : disque système 11 (18.10.10.2.x), disques fixes 13 (18.10.10.1.x), disques amovibles 15
(18.10.10.3.x), DMA 1 (18.10.10.4).

    $bl = $r8 | Where-Object { $_.Name -match '^BitLocker' } | Sort-Object Name   # 40
    Import-Csv $liste | Where-Object { $_.Name -in $bl.Name } | Export-Csv C:\Audit\02-hardening\liste-bitlocker.csv -NoTypeInformation
    Invoke-HardeningKitty -Mode HailMary -FileFindingList C:\Audit\02-hardening\liste-bitlocker.csv -AllowCustomList -Backup -BackupFile C:\Audit\02-hardening\sauvegarde-bitlocker.csv -SkipRestorePoint

Mesure (apres_bitlocker.csv) : score 5,84 - 619 conformes (+40), Low 0, Medium 28 (68 -> 28), High 0, total 647.
Prévision (579 + 40 = 619) confirmée.

Limite à retenir pour le rapport : la mesure prouve que la RÈGLE BitLocker est écrite, pas que le disque est
chiffré. À vérifier séparément (manage-bde -status). Deux réglages exigent la sauvegarde de la clé dans AD DS
(18.10.10.2.10 et équivalents) : effet possible sur l'activation de BitLocker hors domaine, à tester.

Device Guard / VBS : Win32_DeviceGuard sans résultat ; HypervisorPresent = True ; DeviceGuardSmartStatus = Off ;
DeviceGuardAvailableSecurityProperties vide -> la plateforme virtuelle n'expose pas VBS. Device Guard (7) et
LSASS 18.9.26.2 (1) : EXCEPTIONS (limite du lab, à retester sur machine physique ou virtualisation imbriquée).

Progression : ... -> 5,61 (579) -> 5,84 (619).
Reste : 28 = 20 exceptions documentées (lot 18/décisions) + 8 plateforme (Device Guard 7, LSASS 1).
Aucun contrôle restant n'est sans décision.

---------------------------------------------------------------------------

## Phase 3 - Tests d'attaque (06/12/2026, après mise à jour 26H2, état 619/647)

Méthode : attaques simulées sur la VM de lab avec le compte de test `testeur` (utilisateur standard) ; verdict
Bloqué / Détecté / Réussi. Aucun outil de vol d'identifiants lancé : la protection LSASS est prouvée par son état.

| # | Attaque simulée | Contrôle testé | Verdict | Preuve |
|---|---|---|---|---|
| 1 | Force brute sur `testeur` (6 essais, seuil 5) | Lot 1 : verrouillage | BLOQUÉ | Erreurs 1326 puis 1909 au 6e essai ; "Account active : Locked" |
| 2 | Même attaque vue par la défense | Lot 3 : journalisation | DÉTECTÉ | 6 x 4625 + 1 x 4740 (verrouillage au 5e échec, 10:32:48) |
| 3 | Lancer test3.exe depuis C:\Users\Public (en tant que testeur) | Lot 6 : AppLocker | BLOQUÉ | "This program is blocked by group policy" |
| 4 | Élévation de droits (Start-Process -Verb RunAs) en tant que testeur | Lot 7 : UAC | BLOQUÉ | Même message "blocked by group policy" ; cause exacte non isolée (refus UAC ou AppLocker) |
| 5 | Protocoles hérités | Lot 2 : réseau | BLOQUÉ | SMB1 False/Disabled, LLMNR 0, LmCompatibilityLevel 5, NetBIOS 2 (2 cartes) |
| 6 | Vol d'identifiants en mémoire | Lot 7 : LSASS, WDigest | PROTÉGÉ | RunAsPPL = 2, WDigest 0, événement Wininit 12 : "LSASS.exe was started as a protected process with level: 4" (09:50:28) |

Réglages UAC relevés : EnableLUA 1, ConsentPromptBehaviorAdmin 2, ConsentPromptBehaviorUser 0, FilterAdministratorToken 1.
Politique de comptes : seuil de verrouillage 5, durée 15 min, fenêtre 15 min, longueur 14, historique 24, âge max 42 j.

Constats et nuances pour le rapport :
- Détecté n'est pas alerté : les événements 4625/4740 sont dans le journal local mais personne ne les lit en temps réel.
  Recommandation : transfert vers un SIEM avec alerte (hors périmètre de la VM).
- Test 4 : la cause exacte du blocage n'est pas distinguée ; deux contrôles sont en place.
- LSASS : RunAsPPL vaut 2 (protection active, sans verrou UEFI). Le contrôle CIS 18.9.26.2 demande 1 (avec verrou) :
  l'exception du lot 18 reste cohérente. Écart à signaler honnêtement : le lot 7 mentionnait "RunAsPPL dans le registre
  local" sans préciser la valeur.
- Dossier de test supprimé : test3.exe (Test-Path = False). test.exe et test2.exe : Test-Path = False également.
  Le compte `testeur` est conservé et déverrouillé.
- Une ligne 4625 du 05/12/2026 10:08:39 précède les tests ; origine non vérifiée.

---------------------------------------------------------------------------

## Recoupement avec la baseline Microsoft (Policy Analyzer, 06/12/2026)

Objectif : deuxième regard indépendant de HardeningKitty/CIS, avec la baseline officielle "Windows 11 v26H2 Security
Baseline v2" (Microsoft Security Compliance Toolkit 1.0, page microsoft.com/download id=55319) : même version que la VM.
Outil : Policy Analyzer v4.0.2004.13001. PolicyAnalyzer.zip : SHA-256 F2830F79A8E10CA9AF6030EF3C7FBDAD970C125D2F6FAF81649CAE08238E4FFC
(relevé à l'écran). Empreinte de la baseline non relevée : à noter comme manque de traçabilité.
Fichier utilisé : MSFT-Win11-v26H2.PolicyRules (fourni par Microsoft). Script Baseline-LocalInstall.ps1 NON exécuté
(il aurait écrasé la configuration auditée). Méthode : "Compare Effective State" (état réel de la machine).
Export : tableau copié par le presse-papiers vers C:\Audit\02-hardening\comparaison_microsoft.txt (427 lignes).

Résultat : 426 réglages comparés : 199 identiques, 227 différents.
- 22 à valeur différente : 16 plus stricts que Microsoft (8 audits Success and Failure, SMB min 3.1.1, UNC avec chiffrement,
  refus Bureau à distance + Guests, verrouillage 5/15/15), 2 faux écarts (GUID avec accolades, PolicyVersion du pare-feu),
  4 moins stricts : RunAsPPL 2 contre 1 (exception 18.9.26.2), refus réseau Guest seulement (exception 2.2.16),
  EnableNetbios 2 contre 0 (atténué : NetBIOS désactivé par carte, test 5), TypeOfAdminApprovalMode 1 contre 2
  (NOUVEAU : mode "Administrator protection" recommandé par Microsoft, non activé ; sémantique de la valeur à vérifier).
- 205 non configurés chez nous. Policy Analyzer lit les clés de STRATÉGIE : les réglages posés par Set-MpPreference
  apparaissent donc vides (limite de mesure, pas un manque). Répartition : Internet Explorer ~97 (obsolète sous Windows 11),
  Device Guard 8 (limite plateforme), Kerberos/KDC 10 (domaine, lab AD), Defender/Bureau à distance/System 26 (analysés),
  ~64 dans de petits groupes non encore analysés.
- Vérification Get-MpPreference : CloudBlockLevel 2, MAPS 2, CloudExtendedTimeout 50 = valeurs de Microsoft ; DisableBehavior
  Monitoring/RealtimeMonitoring/ScriptScanning/IOAVProtection/BlockAtFirstSeen = False (actifs) ; 2 règles ASR présentes
  (c1db55ab..., d1e49aac... ; actions non comparées) ; SubmitSamplesConsent 1 contre 3 chez Microsoft (choix, pas une faille).
- Manques restants à traiter : HideExclusionsFromLocalAdmins, EnableSmartScreen (stratégie), TypeOfAdminApprovalMode,
  EnableNetbios (stratégie) ; mineurs : OobeEnableRtpAndSigUpdate, EnableDynamicSignatureDroppedEventReporting.
Limite : 64 réglages non classés.

### Application des écarts Microsoft (06/12/2026, accord de l'utilisateur)
Snapshot préalable : 03-avant-ecarts-microsoft (UUID 14a08b49-85ee-4577-acbe-9ef4a12f79e3, pris VM allumée).
Restauration : `VBoxManage snapshot HARD-WIN11 restore "03-avant-ecarts-microsoft"` (VM éteinte).
Sauvegardes .reg dans C:\Audit\02-hardening : sauvegarde-ecarts-windows.reg, -defender.reg, -dnsclient.reg, -uac.reg.
- HideExclusionsFromLocalAdmins = 1 (HKLM\SOFTWARE\Policies\Microsoft\Windows Defender) : appliqué, relu = 1.
  (New-Item sur la clé Defender a répondu "accès refusé" car la clé existe déjà et est protégée ; l'écriture de la valeur a réussi.)
- EnableSmartScreen = 1 (HKLM\SOFTWARE\Policies\Microsoft\Windows\System) : appliqué, relu = 1.
- EnableNetbios = 0 (DNSClient) : choix de l'utilisateur, plus strict que CIS (2). Conséquence : 1 contrôle CIS
  (valeur 2) devient non conforme ; à inscrire au registre comme écart justifié "plus strict que CIS".
- TypeOfAdminApprovalMode = 2 (Administrator protection) : appliqué, redémarrage fait. PREUVE : `whoami` dans la console
  admin renvoie desktop-me0bpum\admin_omar (compte caché d'élévation) ; valeur relue = 2 ; EnableLUA = 1,
  ConsentPromptBehaviorAdmin = 2. Retour arrière : valeur 1 (Legacy) + redémarrage.
  Erreur de ma part : Get-WinEvent sur les ID 15031/15032 échoue (ce sont des traces ETW, pas un journal classique) ; sans effet.
INCIDENT (erreur de ma part, corrigée) : mon bloc de commandes a utilisé `New-Item -Force` sur les clés de stratégie
Windows\System et Windows Defender, qui EXISTAIENT déjà : -Force recrée la clé et efface ses valeurs. Première remesure
après redémarrage : 5.59 / 577 (au lieu de 619) ; comparaison avec apres_bitlocker.csv : réglages Defender (ASR, Network
Protection, scan...) repassés à vide. Correction : `reg import` des deux sauvegardes .reg faites juste avant, puis
réécriture des deux valeurs par Set-ItemProperty seul. Remesure : 5.83 / 618 (Medium 29), rapport apres_ecarts2.csv.
Écart d'un contrôle avec 619 = EnableNetbios 0 (choix assumé, plus strict que CIS qui attend 2).
Leçon : ne jamais utiliser New-Item -Force sur une clé de registre existante ; sauvegarder avant (ce qui a sauvé la situation).
Autre erreur sans conséquence : première remesure faite avec la liste "user" (13 contrôles) au lieu de "machine".
Note : sous Administrator protection, la console admin tourne sous ADMIN_omar ; les réglages "utilisateur" (HKCU)
lus dans cette console concernent ce compte caché, pas omar.
### Tentative d'activation réelle de BitLocker (06/12/2026)
Snapshot préalable : 04-avant-bitlocker (UUID 6966b40a-cebf-46f0-bcd0-e767f92dbacb, VM allumée).
- État initial (manage-bde -status C:) : volume déjà "Used Space Only Encrypted" 100 %, XTS-AES 128, Protection Off,
  Key Protectors : None Found (clé en clair : chiffré mais pas protégé). TPM présent/prêt/activé.
- Politique FVE : méthode de chiffrement non imposée (EncryptionMethodWithXtsOs vide), UseAdvancedStartup=1, sauvegarde AD DS
  activée mais non exigée. Aucun blocage de ce côté.
- Ajout du protecteur "Numerical Password" : RÉUSSI (mot de passe de récupération de 48 chiffres, copié hors VM par
  l'utilisateur). NOTE : il est apparu sur une capture d'écran de la conversation ; lab uniquement, protection non active.
- Ajout du protecteur TPM : ÉCHEC, code 0xc0310116 "TPM PCR values did not match what was calculated from the TCG log",
  avant et après redémarrage. `-protectors -enable` : 0x8031001d (un mot de passe de récupération seul ne suffit pas).
- Diagnostic : tpmtool : TPM 2.0 (spec 1.83, fabricant IBM virtuel), non verrouillé ; "Bitlocker PCR7 Binding State :
  Binding Not Possible".
- Essai : profil de validation UEFI sans PCR 7 (OSPlatformValidation_UEFI : PCR 0, 2, 4, 11 ; sauvegarde
  sauvegarde-fve-avant-pcr.reg). Même erreur : essai ANNULÉ (sous-clé supprimée, UseAdvancedStartup relu = 1).
- Conclusion : limite de plateforme VirtualBox (journal de démarrage du TPM virtuel incohérent), pas une erreur de
  configuration. Écart non résolu : BitLocker non protégé dans la VM ; à valider sur machine physique. Pas de forçage.
- Option non retenue pour l'instant : mot de passe de démarrage (saisie à chaque démarrage, peu pratique pour les labs).
Reste en recommandations : OobeEnableRtpAndSigUpdate, EnableDynamicSignatureDroppedEventReporting, SubmitSamplesConsent (1 vs 3).

---------------------------------------------------------------------------

## Tests d'usage après durcissement (06/12 et 16/12/2026, état 618/647, Administrator protection active)
Objectif : prouver que le durcissement n'empêche pas l'usage normal du poste. Commandes en lecture seule ou
nettoyées après usage. Captures dans D:\durcissement\Preuves\.

| # | Test | Résultat | Verdict |
|---|------|----------|---------|
| 1 | Windows Update : Test-NetConnection windowsupdate.microsoft.com:443 + recherche via l'API Microsoft.Update.Session | TcpTestSucceeded True ; recherche OK, 0 mise à jour en attente (poste à jour après la 26H2) | RÉUSSI |
| 2 | Partage SMB : partage TestUsage créé, fichier relu par \\NOM\TestUsage, puis supprimé | Lecture OK ; Dialect 3.1.1, Signed True, Encrypted False ; partage supprimé (reste ADMIN$, C$, IPC$) | RÉUSSI (en boucle locale) |
| 3 | Bureau à distance : lecture de la configuration (session standard omar) | fDenyTSConnections 1 (stratégie et local) ; NLA (UserAuthentication) 1 ; SecurityLayer 2 (TLS) ; MinEncryptionLevel 3 par stratégie ; fPromptForPassword 1 ; fEncryptRPCTraffic 1 ; fDisableCdm 1 ; 3 règles pare-feu "Remote Desktop" Enabled False ; port 3389 n'écoute pas ; TermService Stopped | CONFORME (RDP fermé, durci s'il est ouvert) |

Nuances :
- Test 1 : 0 mise à jour peut aussi venir du report des mises à jour de fonctionnalités (180 jours, lot 15) : attendu.
- Test 2 : la boucle locale ne traverse pas le pare-feu entrant ; à rejouer depuis HARD-LINUX ou HARD-DC01.
  Encrypted False : le chiffrement SMB n'est pas exigé sur les partages ordinaires (seulement chemins UNC durcis).
- Test 3 : pas de connexion réelle (réseau NAT, pas de redirection de port). RDP est désactivé : un administrateur
  qui en aurait besoin devrait lever fDenyTSConnections par stratégie ; NLA et TLS resteraient alors imposés.
  La valeur locale MinEncryptionLevel = 2 est remplacée par la stratégie (3).
- Observation (16/12) : avec Administrator protection, la session standard d'omar fonctionne normalement
  (Terminal, PowerShell, cmd) ; le premier lancement du Terminal est lent (une vingtaine de secondes).
- Méthode (16/12) : les commandes ont été injectées dans la VM depuis l'hôte via VBoxManage keyboardputscancode
  (conversion AZERTY), à la demande de l'utilisateur ; le mot de passe a été saisi par l'utilisateur.

## Compléments du 16/12/2026 (demande : "faites tout ça entièrement sans exception")
Quatre points restaient ouverts : section utilisateur CIS (19), liste CIS 24H2 contre Windows 26H2, outil officiel
CIS-CAT, BitLocker non protégé. Commandes injectées depuis l'hôte (scancodes), mot de passe saisi par l'utilisateur.

### Incident : écran bleu 0xEF (16/12/2026, environ 11:46)
- Pendant une recherche en lecture seule (Get-ChildItem -Recurse sur C:\Audit et Downloads), la VM a planté :
  BugCheck 0xEF CRITICAL_PROCESS_DIED (VBox.log), précédé de "AHCI#0: Port 0 reset" (délai disque).
- Windows : événement 41 (12:08:27, redémarrage sans arrêt propre) et 6008 (arrêt inattendu à 11:46:13).
  Pas d'événement 1001 : aucun vidage mémoire écrit.
- Cause probable : hôte saturé (2,2 Go de RAM libre sur 16 Go, VM à 6 Go) ; pas lié au durcissement.
  Preuve : Preuves\incident-0xEF-event41.png. Action : libérer de la mémoire sur l'hôte.

### Section 19 CIS (configuration utilisateur, 13 contrôles)
- Avant : 1/13 (seul 19.7.44.1 AlwaysInstallElevated passait, par absence de valeur).
- Outil : LGPO.exe (Security Compliance Toolkit), signature Microsoft vérifiée (Valid). Partage VirtualBox
  "Partage" en lecture seule et transitoire.
- Script cis-user-apply.ps1 : sauvegarde `LGPO /b` (C:\Audit\02-hardening\lgpo-sauvegarde-avant-user), fichier
  texte généré depuis la liste CIS officielle (cis-user-lgpo.txt), `LGPO /t`, gpupdate.
- Mesure en session d'élévation (ADMIN_omar) : 13/13 (apres_user.csv, Preuves\cis-user-13sur13-elevation.png).
- MAIS session normale d'omar : 0/13. Diagnostic :
  - `gpupdate /target:user /force` en session omar : "User Policy Update Failed", événement 7320
    "Group Policy refresh access check failed, 0x5" (omar est un utilisateur standard avec Administrator protection).
  - gpresult : stratégie utilisateur d'omar appliquée pour la dernière fois le 06/12/2026 9:59, date d'activation
    d'Administrator protection (TypeOfAdminApprovalMode = 2). Une reconnexion n'y change rien.
  - Journal GroupPolicy/Operational : à la connexion, Winlogon notifie le service, qui rend la main sans traitement ;
    les seuls événements 4001 ("Starting user logon Policy processing") depuis le 06/12 concernent ADMIN_omar.
  - Fichiers corrects : gpt.ini (Version 65573, extension Registre côté utilisateur), Registry.pol lisible
    (Authenticated Users : RX). Aucun réglage HKLM ne coupe la stratégie de groupe.
  - Conclusion : avec Administrator protection, la stratégie locale "utilisateur" n'est appliquée qu'au compte
    d'élévation, pas au compte standard. Constat d'audit : deux mesures de sécurité qui interfèrent.
- Correction retenue (sans désactiver Administrator protection) : cis-user-profils.ps1 écrit les 13 valeurs dans la
  ruche de chaque profil local (omar, testeur chargé hors session puis déchargé, ADMIN_omar), après sauvegarde .reg
  (C:\Audit\02-hardening\sauvegarde-hkcu-avant-cis19). Résultat : 13/13 écrites et relues pour les 3 comptes.
- Vérification dans la session d'omar (non admin, langage restreint) : 13/13 conformes.
  Test d'altération : omar ne peut modifier ni Software\Policies ni CurrentVersion\Policies ("Requested registry
  access is not allowed"), la valeur reste conforme.
- Limite : ces valeurs ne sont pas réappliquées automatiquement ; un nouveau compte créé plus tard ne les aura pas.
  En entreprise : GPO de domaine (le lab AD le permettra) ou Intune.
- Preuves : cis-user-gpupdate-7320.png, cis-user-gpresult-omar.png, cis-user-gptini.png,
  cis-user-4001-admin-omar-seulement.png, cis-user-ecriture-profils.png, cis-user-13sur13-omar.png,
  cis-user-omar-modif-refusee.png.

### Version des listes (24H2 contre 26H2) et mesures finales (16/12/2026 12:34)
- HardeningKitty (dépôt GitHub à jour) : dernière liste CIS = Windows 11 Enterprise 24H2. Le CIS publie le
  benchmark Windows 11 Enterprise 5.1.1, non converti par HardeningKitty. Pas de liste CIS 25H2/26H2 disponible.
- Contre-mesure : baseline Microsoft 25H2 (déjà dans HardeningKitty v0.9.4, liste signée, aucun téléchargement).
- Résultats (mesures-finales.ps1, rapports copiés dans D:\durcissement\Mesures\) :

| Mesure | Contrôles | Conformes | Écarts |
|--------|-----------|-----------|--------|
| CIS 24H2 machine | 647 | 618 | 29 (inchangé) |
| CIS 24H2 utilisateur (session omar) | 13 | 13 | 0 |
| Microsoft 25H2 machine | 438 | 265 | 173 (172 Medium, 1 Low) |
| Microsoft 25H2 utilisateur | 5 | 2 | 3 (Internet Explorer) |

- Analyse des 173 écarts Microsoft 25H2 machine :
  - 133 Internet Explorer (zones et fonctions) : IE est retiré de Windows 11, hors CIS ; risque faible.
  - 7 Device Guard / VBS : limite VirtualBox déjà documentée.
  - Plus strict que Microsoft (sans action) : élévation par mot de passe (1 au lieu de 2), refus RDP aux invités,
    audit succès et échecs, SMB minimum 3.1.1 (au lieu de 3.0), chemins UNC avec chiffrement exigé.
  - Propre à un domaine (non applicable au poste isolé) : hachage des certificats KDC/Kerberos (10 contrôles),
    LAPS DSRM, ForceKerberosForRpc.
  - Contradiction CIS / Microsoft : MAPS et protection cloud de Defender (CIS niveau 2 : désactivé ; Microsoft :
    activé), LSASS 2 au lieu de 1 (exception CIS déjà documentée), refus réseau du compte invité seul.
  - Vrais écarts mineurs, non appliqués : règles ASR "protection avancée contre les rançongiciels" (dépend du
    cloud) et "PSExec/WMI" (audit), tâche XblGameSave, SMB version maximale non fixée.

### CIS-CAT (outil officiel)
- CIS-CAT Lite (gratuit) évalue Windows 11, mais son téléchargement exige un formulaire d'inscription au nom de
  l'utilisateur (learn.cisecurity.org/cis-cat-lite). Inscription à réaliser par l'auditeur. Étapes prêtes (voir rapport, R9).
- Le score officiel n'est donc pas encore mesuré : les résultats restent ceux de HardeningKitty.

### BitLocker : deuxième tentative, avec clé de démarrage USB (16/12/2026)
- Choix de l'utilisateur : clé USB virtuelle. Snapshot 05-avant-bitlocker-cle-usb (UUID c5bfb5aa-...).
- EnableBDEWithNoTPM passé à 1 (sauvegarde sauvegarde-fve-avant-cle-usb.reg) : exception à CIS 18.10.10.2.14.
- Disque VDI de 64 Mo branché sur un contrôleur USB virtuel (VM éteinte), formaté en FAT32.
- Ajout du protecteur : ÉCHEC 0x8031005e "Group Policy settings do not permit the creation of a recovery key".
  Sans TPM, une clé de démarrage est une clé externe de 256 bits, interdite par CIS 18.10.10.2.6
  (OSRecoveryKey = 0). En plus, CIS 18.10.10.3.14 (RDVDenyWriteAccess = 1) met la clé USB en lecture seule.
- Bilan : protéger le disque dans cette VM coûterait 2 contrôles CIS (616/647). Décision de l'utilisateur : annuler.
- Retour arrière vérifié : `reg import` de la sauvegarde (EnableBDEWithNoTPM = 0, OSRecoveryKey = 0) ; manage-bde :
  chiffré 100 %, seul protecteur "Numerical Password", Protection Off (identique à avant) ; contrôleur USB et disque
  supprimés de la VM.
- Preuves : bitlocker-4-politique-notpm.png, bitlocker-5-cle-refusee-rdv.png, bitlocker-6-erreur-0x8031005e.png,
  bitlocker-7-politique-restauree.png, bitlocker-8-etat-final.png.

## À faire (mis à jour le 16/12/2026, après les compléments)
Windows (HARD-WIN11) - travail principal terminé : CIS machine 618/647 (29 écarts tous décidés), CIS utilisateur 13/13.
- CIS-CAT Lite : inscription par l'utilisateur, puis évaluation officielle (étapes dans le rapport, R9).
- Libérer de la mémoire sur l'hôte avant les prochains labs (incident 0xEF).
- Désactiver le compte de test `testeur` à la fin des labs (`Disable-LocalUser testeur`, console admin) : un
  compte de test actif est un risque résiduel.
- Changer le mot de passe d'omar : il a été exposé hors de la VM pendant le laboratoire.
- Rejouer avec une 2e VM : partage SMB à travers le pare-feu ; Kerberos AES et chiffrement SMB client (lab AD).
- BitLocker : valider la protection réelle sur machine physique (limite VirtualBox, voir plus haut).
- Rapport GRC : relecture humaine des correspondances ISO/NIST ; relever l'empreinte SHA-256 du paquet baseline.
Labs suivants :
- HARD-LINUX : Lynis + OpenSCAP (guide GUIDE_LAB_02_Linux.md).
- HARD-DC01 : PingCastle, BloodHound, BadBlood (guide GUIDE_LAB_03_ActiveDirectory.md).

(Ancien reste, avant lot 20, conservé pour l'historique : 70 non conformes = 48 plateforme + 22 exceptions,
toutes décidées depuis ; voir la section suivante.)

## Décisions sur les 22 contrôles restants (validées par l'utilisateur le 06/12/2026)
A. Non applicable / faux positif (4) : 5.3.2 Browser (service supprimé de Windows 11) ; 2.2.14.2, 2.2.29.2
   (rôle Hyper-V non installé) ; 2.2.29.3 (Application Guard non installé).
B. Exception justifiée (9) : Camera 18.10.11.1 (besoin métier, pas de caméra en VM) ; Store 18.10.66.1 à 66.4
   (mises à jour d'applications) ; IPv6 (désactivation non supportée par Microsoft) ; 2.2.16 (bloquerait les
   comptes locaux du lab) ; LanmanServer 5.23.1 x2 (partage et administration à distance ; risque réduit par
   pare-feu et signature SMB).
C. Provisoire, à rouvrir au lab Active Directory (2) : Kerberos 2.3.11.4 ; Lanman Workstation chiffrement requis.
D. Vérifiés puis décidés (7) :
   - 2.2.23 (Generate security audits) et 2.2.24 (Impersonate a client) : EXCEPTION. L'écart avec CIS vient d'un
     SID supplémentaire S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229, non traduisible
     (IdentityNotMappedException) : origine système, service non identifié ; le retirer pourrait casser un
     composant Windows.
   - 2.2.29.1 (Log on as a service) : EXCEPTION. Valeurs actuelles S-1-5-80-0 (ALL SERVICES) et S-1-5-99-0 ;
     CIS demande "personne", ce qui empêcherait les services de démarrer.
   - WpnService x2 (5.34.1/5.34.2) : EXCEPTION (état Running/Automatic) ; impact sur l'interface de Windows
     non démontré, gain de sécurité faible.
   - WinHttpAutoProxySvc x2 (5.37.1/5.37.2) : À APPLIQUER (état Running/Manual) ; WPAD est une surface d'attaque
     connue et le lab n'utilise pas de proxy.
Bilan : 20 exceptions (4 non applicables, 14 justifiées dont 3 droits + WpnService x2, 2 provisoires AD) et
2 contrôles appliqués (WinHttpAutoProxySvc). Total 22.

Application WinHttpAutoProxySvc (liste-winhttp.csv, 2 contrôles, sauvegarde-winhttp.csv) : une seule écriture
de registre affichée (5.37.1, valeur Start) ; le contrôle 5.37.2 lit la même valeur.
Mesure (apres_winhttp.csv) : score 5,61 - 579 conformes (+2), Low 0, Medium 68, High 0, total 647.
Le service reste en exécution jusqu'au prochain redémarrage (démarrage configuré sur Désactivé).
Note : HardeningKitty affiche "Windows build 26100.1" (chaîne ancienne) ; la preuve du build est la valeur du
registre : 26300.9974, 26H2.

Progression : ... -> 5,59 (577) -> 5,61 (579).
Reste : 68 = 48 couche plateforme (BitLocker 40, Device Guard 7, LSASS 1) + 20 exceptions documentées.

SNAPSHOT pris à chaud (06/12/2026) : "02-avant-couche-plateforme" (UUID dc5bae96-17f8-41e1-825b-1a121b24450b),
état : Windows 11 26H2, 579/647 conformes (score 5,61). Premier snapshot de cette VM, décidé par l'utilisateur
avant de toucher au démarrage et au chiffrement (BitLocker, VBS, Credential Guard, Secure Launch).
Retour arrière : VBoxManage snapshot HARD-WIN11 restore "02-avant-couche-plateforme" (VM éteinte).
Ancienne liste à cette date (toutes traitées depuis : exceptions décidées, BitLocker tenté et documenté,
Phase 3 et Phase 4 faites, test.exe/test2.exe supprimés, Test-Path = False) :
- Exceptions restantes : Kerberos 2.3.11.4, droits 2.2.14.2 / 2.2.16 / 2.2.23 / 2.2.24 / 2.2.29.x
- Plateforme : BitLocker, Secure Boot, VBS / Credential Guard (limites possibles sous VirtualBox)
- Mises à jour Windows (stratégie)
- Phase 3 : tests d'attaque (compte testeur conservé)
- Phase 4 : rapport GRC (avant/après, ISO 27001 Annexe A, NIST, ANSSI, registre d'acceptation des risques)
- Nettoyage : vérifier la suppression de test.exe / test2.exe (Test-Path)
