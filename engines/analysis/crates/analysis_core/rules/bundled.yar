/*
 * MeruDevTools — bundled YARA-X detection rules (Phase 4).
 *
 * Defensive, identification-oriented rules only: they classify a sample
 * (managed .NET, packer/protector markers, generic dropper strings) so the
 * analytics engine can raise a verdict. They intentionally contain no offensive
 * payloads. Analysts extend this set by pointing MERU_YARA_RULES at their own
 * .yar file (which is scanned in addition to these).
 */

rule dotnet_managed_assembly
{
    meta:
        description = "CLR metadata stream signature (managed .NET assembly)"
    strings:
        $mz = { 4D 5A }
        $bsjb = "BSJB"
    condition:
        $mz at 0 and $bsjb
}

rule dotnet_reactor_protected
{
    meta:
        description = ".NET Reactor protector markers"
    strings:
        $a = ".NET Reactor" ascii wide
        $b = "NecroBit" ascii wide
    condition:
        any of them
}

rule confuserex_protected
{
    meta:
        description = "ConfuserEx / derivative protector marker"
    strings:
        $a = "ConfusedByAttribute" ascii
        $b = "ConfuserEx" ascii wide
    condition:
        any of them
}

rule upx_packed
{
    meta:
        description = "UPX packer section names"
    strings:
        $u0 = "UPX0"
        $u1 = "UPX1"
    condition:
        all of them
}

rule generic_dropper_strings
{
    meta:
        description = "Command-shell / script launch strings commonly used by droppers"
    strings:
        $a = "cmd.exe /c" nocase ascii wide
        $b = "powershell" nocase ascii wide
        $c = "-EncodedCommand" nocase ascii wide
        $d = "rundll32" nocase ascii wide
    condition:
        2 of them
}
