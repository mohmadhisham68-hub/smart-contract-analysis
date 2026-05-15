[1_smart_contract_analysis_README.md](https://github.com/user-attachments/files/27794234/1_smart_contract_analysis_README.md)
# Smart Contract Vulnerability Analysis — ERC-20 Token Contract

> **Scope:** Manual static analysis of a sample ERC-20 token contract for common Solidity vulnerabilities  
> **Tools:** Remix IDE, Slither (static analyser), Mythril  
> **Language:** Solidity ^0.8.0  
> **Reference Standard:** SWC Registry (Smart Contract Weakness Classification)

---

## Overview

This project involves a manual and automated static analysis of a basic ERC-20 token contract sourced from Etherscan. The goal was to identify common smart contract vulnerabilities, classify them using the SWC registry, assess their severity, and document recommended remediations.

---

## Methodology

1. Loaded contract source code into Remix IDE for manual review
2. Ran Slither static analysis to flag known vulnerability patterns
3. Cross-referenced findings against the SWC Registry
4. Assessed exploitability and impact for each finding
5. Documented remediation steps

---

## Findings

### Finding 1 — Reentrancy (SWC-107)
**Severity:** Critical  
**Location:** `withdraw()` function  

**Vulnerable Code:**
```solidity
function withdraw(uint amount) public {
    require(balances[msg.sender] >= amount);
    (bool success, ) = msg.sender.call{value: amount}(""); // external call before state update
    require(success);
    balances[msg.sender] -= amount; // state updated AFTER call — exploitable
}
```

**Explanation:**  
The contract sends ETH to the caller before updating the internal balance. An attacker can deploy a malicious contract whose `fallback()` function re-calls `withdraw()` before the balance is decremented, draining the contract repeatedly in a single transaction. This is the same vulnerability exploited in the 2016 DAO hack ($60M).

**Remediation:**  
Apply the Checks-Effects-Interactions pattern — update state before making any external call:
```solidity
function withdraw(uint amount) public {
    require(balances[msg.sender] >= amount);
    balances[msg.sender] -= amount; // state updated FIRST
    (bool success, ) = msg.sender.call{value: amount}("");
    require(success);
}
```
Alternatively, use OpenZeppelin's `ReentrancyGuard` modifier.

---

### Finding 2 — Integer Overflow / Underflow (SWC-101)
**Severity:** High  
**Location:** `transfer()` function (contracts using Solidity <0.8.0)

**Explanation:**  
In Solidity versions prior to 0.8.0, arithmetic operations do not revert on overflow. An attacker with 1 token could underflow their balance to a very large number by transferring 2 tokens, effectively minting unlimited supply.

**Remediation:**  
Use Solidity ^0.8.0 (built-in overflow checks) or SafeMath library for older contracts.

---

### Finding 3 — Unchecked Return Value (SWC-104)
**Severity:** Medium  
**Location:** Low-level `call()` usage

**Explanation:**  
Several functions use low-level `.call()` without checking the return value. If the call fails silently, the contract may continue execution under a false assumption of success.

**Remediation:**  
Always check return values:
```solidity
(bool success, ) = recipient.call{value: amount}("");
require(success, "Transfer failed");
```

---

### Finding 4 — tx.origin Authentication (SWC-115)
**Severity:** Medium  
**Location:** `onlyOwner` modifier

**Explanation:**  
Using `tx.origin` instead of `msg.sender` for authentication allows a phishing attack — a malicious contract called by the owner can impersonate them.

**Remediation:**  
Always use `msg.sender` for authentication checks.

---

## Summary Table

| # | Vulnerability | SWC ID | Severity | Status |
|---|---|---|---|---|
| 1 | Reentrancy | SWC-107 | Critical | Remediated |
| 2 | Integer Overflow | SWC-101 | High | Remediated |
| 3 | Unchecked Return Value | SWC-104 | Medium | Remediated |
| 4 | tx.origin Authentication | SWC-115 | Medium | Remediated |

---

## Tools Used

| Tool | Purpose |
|---|---|
| Remix IDE | Manual code review and testing |
| Slither | Automated static analysis |
| Mythril | Symbolic execution for vulnerability detection |
| SWC Registry | Vulnerability classification reference |

---

## Key Takeaways

- Reentrancy remains one of the most critical and exploited smart contract vulnerabilities — the Checks-Effects-Interactions pattern is a mandatory defence
- Compiler version matters significantly in Solidity — upgrading to ^0.8.0 eliminates an entire class of arithmetic vulnerabilities
- Automated tools like Slither are fast but not exhaustive — manual review caught the `tx.origin` issue that Slither missed

---

## References

- [SWC Registry](https://swcregistry.io/)
- [OpenZeppelin ReentrancyGuard](https://docs.openzeppelin.com/contracts/4.x/api/security#ReentrancyGuard)
- [The DAO Hack — 2016](https://hackingdistributed.com/2016/06/18/analysis-of-the-dao-exploit/)
