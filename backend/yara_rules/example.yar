rule Suspicious_Base64_Powershell
{
    meta:
        description = "Detecte une commande PowerShell encodee en base64 (technique courante d'obfuscation)"
    strings:
        $s1 = "powershell -enc" nocase
        $s2 = "FromBase64String" nocase
    condition:
        any of them
}
