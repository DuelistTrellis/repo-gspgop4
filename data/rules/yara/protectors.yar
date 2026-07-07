/*
 * MeruDevTools bundled YARA rules — commercial protector / VM detection.
 * Loaded by analysis_core (YARA-X) during the auto pipeline's identify stage.
 */

rule VMProtect_Generic
{
    meta:
        author = "MeruDevTools"
        description = "Generic VMProtect 2.x/3.x markers"
        protection = "VMPROTECT"
    strings:
        $s1 = ".vmp0" ascii
        $s2 = ".vmp1" ascii
        $s3 = "VMProtect" ascii wide
    condition:
        any of them
}

rule Themida_WinLicense
{
    meta:
        author = "MeruDevTools"
        description = "Themida / WinLicense (Oreans) markers"
        protection = "THEMIDA"
    strings:
        $o1 = "Oreans" ascii wide
        $s1 = { 9C 60 }            // pushfd; pushad VM entry
        $s2 = ".themida" ascii
        $s3 = ".winlice" ascii
    condition:
        $o1 or $s2 or $s3 or $s1
}

rule Enigma_Protector
{
    meta:
        author = "MeruDevTools"
        description = "Enigma Protector markers"
        protection = "ENIGMA"
    strings:
        $s1 = ".enigma1" ascii
        $s2 = ".enigma2" ascii
    condition:
        any of them
}
