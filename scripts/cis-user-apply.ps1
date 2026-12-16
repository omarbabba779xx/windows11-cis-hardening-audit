# CIS Windows 11 Enterprise 24H2 - section 19 (configuration UTILISATEUR), 13 controles.
# A lancer dans une console PowerShell ADMIN de la VM HARD-WIN11.
# Methode : strategie locale "Configuration utilisateur" via LGPO.exe (Microsoft, signe),
# pour que les reglages s'appliquent a TOUS les utilisateurs (omar, testeur, compte d'elevation admin_omar).
$ErrorActionPreference = 'Stop'
$out   = 'C:\Audit\02-hardening'
$hk    = 'C:\Audit\Outils\HardeningKitty-v.0.9.4'
$liste = "$hk\lists\finding_list_cis_microsoft_windows_11_enterprise_24h2_user.csv"
$lgpoDir = 'C:\Audit\Outils\LGPO'

# 1. LGPO depuis le dossier partage (lecture seule), controle de la signature Microsoft
if (-not (Test-Path "$lgpoDir\LGPO.exe")) {
    Expand-Archive '\\VBOXSVR\Partage\LGPO.zip' -DestinationPath $lgpoDir -Force
}
$exe = Get-ChildItem $lgpoDir -Recurse -Filter LGPO.exe | Select-Object -First 1
$sig = Get-AuthenticodeSignature $exe.FullName
"LGPO : $($exe.FullName) - signature $($sig.Status) - $($sig.SignerCertificate.Subject)"
if ($sig.Status -ne 'Valid') { throw 'Signature LGPO invalide : arret.' }

# 2. Sauvegarde de la strategie locale actuelle (retour arriere : LGPO.exe /g <dossier>)
$bak = "$out\lgpo-sauvegarde-avant-user"
New-Item -ItemType Directory $bak -Force | Out-Null
& $exe.FullName /b $bak /n 'Avant CIS section 19' | Out-Null
"Sauvegarde strategie locale : $bak"

# 3. Generation du fichier texte LGPO a partir de la liste CIS officielle de HardeningKitty
$l = Import-Csv $liste
$lignes = foreach ($r in $l) {
    if ($r.Method -ne 'Registry' -or $r.RegistryPath -notlike 'HKCU:\*') { throw "Controle inattendu : $($r.ID)" }
    'User'
    $r.RegistryPath -replace '^HKCU:\\', ''
    $r.RegistryItem
    'DWORD:' + $r.RecommendedValue
    ''
}
$txt = "$out\cis-user-lgpo.txt"
$lignes | Set-Content $txt -Encoding Ascii
"Fichier LGPO : $txt ($($l.Count) controles)"

# 4. Application puis rafraichissement de la strategie utilisateur
& $exe.FullName /t $txt | Out-Null
"LGPO /t : code $LASTEXITCODE"
gpupdate /target:user /force | Out-Null
"gpupdate utilisateur : fait"

# 5. Mesure HardeningKitty (session d'elevation) dans un fichier neuf
Import-Module "$hk\HardeningKitty.psm1" -Force
Invoke-HardeningKitty -Mode Audit -FileFindingList $liste -Report -ReportFile "$out\apres_user.csv" | Out-Null
$res = Import-Csv "$out\apres_user.csv" | Select-Object -First 13
"Mesure session d'elevation ($env:USERNAME) : $(@($res | Where-Object Severity -eq 'Passed').Count) / 13 conformes"
$res | Where-Object Severity -ne 'Passed' | Select-Object ID, Name, Result, Recommended | Format-Table -AutoSize -Wrap
