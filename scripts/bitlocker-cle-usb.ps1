# BitLocker : protecteur "cle de demarrage" sur le disque USB virtuel (64 Mo). Console ADMIN.
# Prerequis deja fait : HKLM\SOFTWARE\Policies\Microsoft\FVE\EnableBDEWithNoTPM = 1 (exception CIS 18.10.10.2.14).
$ErrorActionPreference = 'Stop'
$usb = @(Get-Disk | Where-Object BusType -eq 'USB')
if ($usb.Count -ne 1) { throw "Il faut exactement 1 disque USB, trouve : $($usb.Count)" }
$disk = $usb[0]
"Disque USB : numero $($disk.Number), $([math]::Round($disk.Size/1MB)) Mo, $($disk.FriendlyName)"
if ($disk.Size -gt 128MB) { throw 'Disque USB trop grand : ce n''est pas la cle virtuelle de 64 Mo. Arret.' }
if ($disk.PartitionStyle -eq 'RAW') { Initialize-Disk -Number $disk.Number -PartitionStyle MBR }
$part = Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue | Where-Object DriveLetter
if (-not $part) {
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel 'BLKEY' -Confirm:$false | Out-Null
    $part = Get-Partition -DiskNumber $disk.Number | Where-Object DriveLetter
}
$L = "$($part.DriveLetter):"
"Volume de la cle : $L"
manage-bde -protectors -add C: -StartupKey $L
manage-bde -protectors -enable C:
''
'--- Etat apres ---'
manage-bde -status C: | Select-String 'Conversion|Percentage|Protection|Method|Key Protectors'
manage-bde -protectors -get C: | Select-String 'External Key|Numerical Password|ID:|\.BEK'
Get-ChildItem $L -Force | Select-Object Name, Length, Attributes | Format-Table -AutoSize
