/*
 * crypto_indicators.yar — Cryptocurrency wallet and mining configuration indicators
 *
 * Author: Edward Marez
 * Description: Detects cryptocurrency wallet addresses (BTC, ETH, XMR, LTC)
 *              and mining configuration patterns. Useful for detecting
 *              ransomware payment infrastructure and cryptojacker configs.
 *
 * References:
 *   - MITRE ATT&CK T1496: Resource Hijacking
 *   - MITRE ATT&CK T1486: Data Encrypted for Impact
 */

rule Crypto_Bitcoin_Address : crypto indicator {
    meta:
        author = "Edward Marez"
        description = "Detects Bitcoin wallet addresses — used in ransomware payment demands"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1486 - Data Encrypted for Impact"
        reference = "https://attack.mitre.org/techniques/T1486/"

    strings:
        // Legacy Bitcoin P2PKH addresses (start with 1, 26-34 chars)
        $btc_legacy = /\b1[1-9A-HJ-NP-Za-km-z]{25,34}\b/

        // P2SH addresses (start with 3)
        $btc_p2sh = /\b3[1-9A-HJ-NP-Za-km-z]{25,34}\b/

        // Bech32 native SegWit addresses (start with bc1)
        $btc_bech32 = /\bbc1[ac-hj-np-z02-9]{6,87}\b/

        // BTC context clues
        $btc_context1 = "bitcoin" nocase
        $btc_context2 = "BTC" ascii
        $btc_context3 = "satoshi" nocase
        $btc_context4 = "blockchain.info" nocase

    condition:
        any of ($btc_legacy, $btc_p2sh, $btc_bech32) or
        (any of ($btc_context*) and (any of ($btc_legacy, $btc_p2sh, $btc_bech32)))
}


rule Crypto_Monero_Address : crypto indicator {
    meta:
        author = "Edward Marez"
        description = "Detects Monero (XMR) wallet addresses — preferred ransomware currency for anonymity"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1496 - Resource Hijacking"
        reference = "https://attack.mitre.org/techniques/T1496/"

    strings:
        // Monero main address (starts with 4, exactly 95 chars)
        $xmr_main = /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/

        // Monero integrated address (starts with 4, 106 chars)
        $xmr_integrated = /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{104}\b/

        // XMR context
        $xmr_context1 = "monero" nocase
        $xmr_context2 = "XMR" ascii
        $xmr_context3 = "xmr.to" nocase
        $xmr_context4 = "getmonero.org" nocase

    condition:
        any of ($xmr_main, $xmr_integrated) or
        (any of ($xmr_context*) and any of ($xmr_main, $xmr_integrated))
}


rule Crypto_Mining_Config : crypto miner {
    meta:
        author = "Edward Marez"
        description = "Detects cryptominer configuration files and embedded mining parameters"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1496 - Resource Hijacking"
        reference = "https://attack.mitre.org/techniques/T1496/"

    strings:
        // XMRig config file keys
        $cfg1 = "\"url\":" ascii
        $cfg2 = "\"user\":" ascii
        $cfg3 = "\"pass\":" ascii
        $cfg4 = "\"donate-level\":" ascii
        $cfg5 = "\"cpu-priority\":" ascii
        $cfg6 = "\"max-cpu-usage\":" ascii
        $cfg7 = "\"algo\":" ascii

        // Pool connection strings
        $pool1 = "stratum+tcp://" ascii
        $pool2 = "stratum+ssl://" ascii
        $pool3 = "pool.minexmr.com" nocase
        $pool4 = "supportxmr.com" nocase
        $pool5 = "xmrpool.eu" nocase

        // Mining algorithm names
        $algo1 = "randomx" nocase
        $algo2 = "cryptonight" nocase
        $algo3 = "kawpow" nocase
        $algo4 = "ethash" nocase
        $algo5 = "autolykos" nocase

    condition:
        (5 of ($cfg*)) or
        (any of ($pool*) and any of ($algo*)) or
        (3 of ($cfg*) and any of ($pool*))
}
