rule QNXPortProof
{
    strings:
        $proof = "QNX-YARA-PORT-PROOF-STRING"
    condition:
        $proof
}
