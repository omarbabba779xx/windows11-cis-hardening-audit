# Mesures finales HardeningKitty (console ADMIN). Rapports neufs, horodates.
$hk  = 'C:\Audit\Outils\HardeningKitty-v.0.9.4'
$out = 'C:\Audit\02-hardening'
$t   = Get-Date -Format 'yyyyMMdd-HHmm'
Import-Module "$hk\HardeningKitty.psm1" -Force
$mesures = @(
    @{ Nom = 'CIS 24H2 machine';            Liste = 'finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv'; Rapport = "final_cis24h2_machine_$t.csv" },
    @{ Nom = 'Microsoft baseline 25H2 machine'; Liste = 'finding_list_msft_security_baseline_windows_11_25h2_machine.csv'; Rapport = "final_msft25h2_machine_$t.csv" },
    @{ Nom = 'Microsoft baseline 25H2 user';    Liste = 'finding_list_msft_security_baseline_windows_11_25h2_user.csv';    Rapport = "final_msft25h2_user_$t.csv" }
)
$synthese = foreach ($m in $mesures) {
    Invoke-HardeningKitty -Mode Audit -FileFindingList "$hk\lists\$($m.Liste)" -Report -ReportFile "$out\$($m.Rapport)" | Out-Null
    $r = Import-Csv "$out\$($m.Rapport)"
    [pscustomobject]@{
        Mesure  = $m.Nom
        Total   = $r.Count
        Conformes = @($r | Where-Object Severity -eq 'Passed').Count
        Low     = @($r | Where-Object Severity -eq 'Low').Count
        Medium  = @($r | Where-Object Severity -eq 'Medium').Count
        High    = @($r | Where-Object Severity -eq 'High').Count
        Rapport = $m.Rapport
    }
}
Clear-Host
$synthese | Format-Table -AutoSize
$synthese | Export-Csv "$out\synthese_mesures_$t.csv" -NoTypeInformation -Encoding UTF8
'--- Ecarts baseline Microsoft 25H2 machine (Medium/High) ---'
Import-Csv "$out\final_msft25h2_machine_$t.csv" | Where-Object { $_.Severity -in 'Medium','High' } |
    Select-Object ID, Name, Result, Recommended | Format-Table -AutoSize -Wrap | Out-String -Width 160
