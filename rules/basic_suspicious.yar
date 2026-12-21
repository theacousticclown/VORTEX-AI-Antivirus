rule VORTEX_EICAR_Test
{
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule VORTEX_Suspicious_Powershell_Download
{
    strings:
        $download_a = "DownloadString" nocase
        $download_b = "Net.WebClient" nocase
        $download_c = "Invoke-Expression" nocase
    condition:
        2 of them
}
