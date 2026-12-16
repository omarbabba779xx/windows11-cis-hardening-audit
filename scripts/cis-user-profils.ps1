# CIS section 19 : ecriture directe des 13 valeurs dans le profil de chaque utilisateur local.
# Raison : avec la protection administrateur (TypeOfAdminApprovalMode=2), le service de strategie
# ne traite la strategie utilisateur que pour le compte d'elevation ADMIN_omar, jamais pour omar
# (journal GroupPolicy/Operational : aucun evenement 4001 pour omar depuis le 06/12/2026).
# A lancer dans une console PowerShell ADMIN.
$ErrorActionPreference = 'Stop'
$out   = 'C:\Audit\02-hardening'
$liste = Import-Csv 'C:\Audit\Outils\HardeningKitty-v.0.9.4\lists\finding_list_cis_microsoft_windows_11_enterprise_24h2_user.csv'
$bak   = "$out\sauvegarde-hkcu-avant-cis19"
New-Item -ItemType Directory $bak -Force | Out-Null

$profils = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
    Where-Object { $_.PSChildName -like 'S-1-5-21-*' }

foreach ($p in $profils) {
    $sid  = $p.PSChildName
    $dir  = $p.GetValue('ProfileImagePath')
    $nom  = Split-Path $dir -Leaf
    $charge = Test-Path "Registry::HKEY_USERS\$sid"
    $racine = "HKEY_USERS\$sid"
    if (-not $charge) {
        $dat = Join-Path $dir 'NTUSER.DAT'
        if (-not (Test-Path $dat)) { "$nom : pas de NTUSER.DAT, ignore"; continue }
        $racine = "HKEY_USERS\CIS19_$($sid.Split('-')[-1])"
        reg load $racine $dat | Out-Null
    }
    # Sauvegarde des deux branches concernees (si elles existent)
    foreach ($b in 'Software\Policies', 'Software\Microsoft\Windows\CurrentVersion\Policies') {
        if (Test-Path "Registry::$racine\$b") {
            reg export "$racine\$b" "$bak\$nom-$($b -replace '\\','_').reg" /y | Out-Null
        }
    }
    $ok = 0
    foreach ($r in $liste) {
        $cle = "Registry::$racine\" + ($r.RegistryPath -replace '^HKCU:\\', '')
        if (-not (Test-Path $cle)) { New-Item -Path $cle -Force | Out-Null }   # seulement si la cle n'existe pas
        Set-ItemProperty -Path $cle -Name $r.RegistryItem -Value ([int]$r.RecommendedValue) -Type DWord
        if ((Get-ItemProperty -Path $cle).($r.RegistryItem) -eq [int]$r.RecommendedValue) { $ok++ }
    }
    "$nom ($sid) : $ok / $($liste.Count) valeurs ecrites et relues" + $(if (-not $charge) { ' [profil hors session]' } else { '' })
    if (-not $charge) { [gc]::Collect(); Start-Sleep 1; reg unload $racine | Out-Null }
}
"Sauvegardes : $bak"
