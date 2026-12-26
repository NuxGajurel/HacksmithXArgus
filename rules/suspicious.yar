rule Encoded_PowerShell_Command
{
    meta:
        description = "PowerShell started with an encoded command"
    strings:
        $ps = "powershell" nocase
        $enc = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}/ nocase
    condition:
        $ps and $enc
}

rule Executable_In_ProgramData
{
    meta:
        description = "Executable path under ProgramData"
    strings:
        $path = /\\ProgramData\\[^\r\n",]{1,120}\.exe/ nocase
    condition:
        $path
}
