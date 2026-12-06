// Reguli YARA ale laboratorului CyberTecka. Probele din laborator sunt inerte
// (nu se executa niciodata, domeniile sunt .invalid); regulile cauta tipare
// reale, documentate public. `severity` decide verdictul, `mitre` tehnica ATT&CK.
//
// Regula EICAR contine doar fragmente ale sirului de test, nu fisierul complet.

rule EICAR_Test_File {
  meta:
    description = "EICAR anti-malware test file (a harmless industry test string)"
    severity = "malicious"
    reference = "eicar.org anti-malware test file"
  strings:
    $head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    $name = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
  condition:
    $head at 0 and $name and filesize < 256
}

rule Linux_Reverse_Shell {
  meta:
    description = "Interactive shell redirected to a network socket"
    severity = "malicious"
    mitre = "T1059.004"
    reference = "MITRE ATT&CK T1059.004 Unix Shell"
  strings:
    $dev_tcp = /\/dev\/(tcp|udp)\/[A-Za-z0-9.\-]+\/[0-9]{1,5}/
    $bash_i = /bash\s+-i\s*>&/
    $nc_e = /\bnc(at)?\s+[^\n]{0,40}-e\s+\/bin\/(ba)?sh/
  condition:
    any of them
}

rule Download_And_Execute {
  meta:
    description = "Downloads a remote payload and pipes it straight into a shell"
    severity = "malicious"
    mitre = "T1105"
    reference = "MITRE ATT&CK T1105 Ingress Tool Transfer"
  strings:
    $pipe = /(curl|wget)\s[^\n|]{0,200}\|\s*(ba)?sh\b/
  condition:
    $pipe
}

rule Persistence_Cron_Or_Systemd {
  meta:
    description = "Installs persistence through cron or a systemd unit"
    severity = "suspicious"
    mitre = "T1053.003"
    reference = "MITRE ATT&CK T1053.003 Cron, T1543.002 Systemd Service"
  strings:
    $cron = /crontab\s+-|\/etc\/cron\./
    $systemd = /systemctl\s+(--user\s+)?enable/
  condition:
    any of them
}

rule ELF_Packed_UPX {
  meta:
    description = "ELF binary packed with UPX, a common way to hide a dropper"
    severity = "suspicious"
    mitre = "T1027.002"
    reference = "MITRE ATT&CK T1027.002 Software Packing"
  strings:
    $upx = "UPX!"
  condition:
    uint32(0) == 0x464c457f and $upx
}

rule Ransom_Note {
  meta:
    description = "Ransom note: says the files were encrypted and asks for contact or payment for the key"
    severity = "suspicious"
    mitre = "T1486"
    reference = "MITRE ATT&CK T1486 Data Encrypted for Impact (ransom note left next to the encrypted files)"
  strings:
    $encrypted = /your (important |personal )?(files|documents|data) (have been|has been|were|are) encrypted/ nocase
    $key = /(decrypt|decryption|private) key/ nocase
    $pay = /\b(bitcoin|btc|monero|xmr)\b/ nocase
    $contact = /contact[^\n]{0,40}@[a-z0-9.\-]+/ nocase
    $onion = /[a-z2-7]{16,56}\.onion/ nocase
  condition:
    filesize < 64KB and $encrypted and 2 of ($key, $pay, $contact, $onion)
}
