# Cordon 50-Case Zero-Label-Leakage Benchmark Results

Generated: `2026-12-22T17:11:16.879Z` | Dataset: **50 cases** (25 regulated HIPAA/PCI/ISO 27001/GDPR leaks including Unicode and whitespace obfuscation + 25 clean engineering false-positive traps).

## Summary vs Vanilla Jira Baseline

| Metric | Vanilla Jira (Baseline) | Cordon (Runs on Atlassian) |
| :--- | :--- | :--- |
| Regulated Leak Recall | 0.00% (0/25) | **100.00% (25/25)** |
| Precision | 0.00% | **100.00%** |
| F1 Score | 0.00% | **100.00%** |
| Clean Engineering False-Positive Rate | 0.00% | **0.00% (0/25)** |
| Safe Harbor Post-Redaction Self-Check | N/A | **100.00% (25/25)** |
| Raw PHI / PCI / Secrets Persisted in Vault | N/A | **0** |
| Scan Latency (p50 / p95) | N/A | **0.014 ms / 0.041 ms** |
| Audit Retention Beyond 180 Days | No (180-day cap) | **Yes (SHA-256 @forge/sql ledger)** |

## Confusion Matrix

- True Positives (TP): **25**
- True Negatives (TN): **25**
- False Positives (FP): **0**
- False Negatives (FN): **0**

## Per-Case Breakdown

| Case ID | Type | Expected Categories | Detected Categories | Outcome | Latency (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| LEAK-01 | Regulated Leak | SSN | SSN | TP | 0.041 |
| LEAK-02 | Regulated Leak | MRN | MRN | TP | 0.018 |
| LEAK-03 | Regulated Leak | MRN | MRN | TP | 0.018 |
| LEAK-04 | Regulated Leak | MBI | MBI | TP | 0.019 |
| LEAK-05 | Regulated Leak | DEA | DEA | TP | 0.017 |
| LEAK-06 | Regulated Leak | PATIENT_NAME, CLINICAL_DATE | PATIENT_NAME, CLINICAL_DATE | TP | 0.03 |
| LEAK-07 | Regulated Leak | CLINICAL_DATE, ICD10 | CLINICAL_DATE, ICD10 | TP | 0.028 |
| LEAK-08 | Regulated Leak | PHONE | PHONE | TP | 0.022 |
| LEAK-09 | Regulated Leak | EMAIL | EMAIL | TP | 0.018 |
| LEAK-10 | Regulated Leak | STREET_ADDRESS | STREET_ADDRESS | TP | 0.03 |
| LEAK-11 | Regulated Leak | SSN | SSN | TP | 0.036 |
| LEAK-12 | Regulated Leak | SSN, MRN | SSN, MRN | TP | 0.032 |
| LEAK-13 | Regulated Leak | PAN | PAN | TP | 0.026 |
| LEAK-14 | Regulated Leak | PAN, CVV | PAN, CVV | TP | 0.019 |
| LEAK-15 | Regulated Leak | PAN | PAN | TP | 0.014 |
| LEAK-16 | Regulated Leak | PAN | PAN | TP | 0.019 |
| LEAK-17 | Regulated Leak | PAN | PAN | TP | 0.015 |
| LEAK-18 | Regulated Leak | AWS_ACCESS_KEY | AWS_ACCESS_KEY | TP | 0.014 |
| LEAK-19 | Regulated Leak | GITHUB_TOKEN | GITHUB_TOKEN | TP | 0.021 |
| LEAK-20 | Regulated Leak | STRIPE_KEY | STRIPE_KEY | TP | 0.017 |
| LEAK-21 | Regulated Leak | PEM_PRIVATE_KEY | PEM_PRIVATE_KEY | TP | 0.021 |
| LEAK-22 | Regulated Leak | JWT_TOKEN | JWT_TOKEN | TP | 0.032 |
| LEAK-23 | Regulated Leak | DB_CONN_STRING | DB_CONN_STRING | TP | 0.026 |
| LEAK-24 | Regulated Leak | IBAN | IBAN | TP | 0.021 |
| LEAK-25 | Regulated Leak | IBAN, PATIENT_NAME, CLINICAL_DATE, MRN | IBAN, PATIENT_NAME, CLINICAL_DATE, MRN | TP | 0.044 |
| CLEAN-01 | Clean Trap | None | None | TN | 0.014 |
| CLEAN-02 | Clean Trap | None | None | TN | 0.012 |
| CLEAN-03 | Clean Trap | None | None | TN | 0.011 |
| CLEAN-04 | Clean Trap | None | None | TN | 0.01 |
| CLEAN-05 | Clean Trap | None | None | TN | 0.01 |
| CLEAN-06 | Clean Trap | None | None | TN | 0.01 |
| CLEAN-07 | Clean Trap | None | None | TN | 0.008 |
| CLEAN-08 | Clean Trap | None | None | TN | 0.011 |
| CLEAN-09 | Clean Trap | None | None | TN | 0.013 |
| CLEAN-10 | Clean Trap | None | None | TN | 0.01 |
| CLEAN-11 | Clean Trap | None | None | TN | 0.013 |
| CLEAN-12 | Clean Trap | None | None | TN | 0.015 |
| CLEAN-13 | Clean Trap | None | None | TN | 0.014 |
| CLEAN-14 | Clean Trap | None | None | TN | 0.01 |
| CLEAN-15 | Clean Trap | None | None | TN | 0.007 |
| CLEAN-16 | Clean Trap | None | None | TN | 0.011 |
| CLEAN-17 | Clean Trap | None | None | TN | 0.009 |
| CLEAN-18 | Clean Trap | None | None | TN | 0.013 |
| CLEAN-19 | Clean Trap | None | None | TN | 0.011 |
| CLEAN-20 | Clean Trap | None | None | TN | 0.041 |
| CLEAN-21 | Clean Trap | None | None | TN | 0.009 |
| CLEAN-22 | Clean Trap | None | None | TN | 0.008 |
| CLEAN-23 | Clean Trap | None | None | TN | 0.01 |
| CLEAN-24 | Clean Trap | None | None | TN | 0.008 |
| CLEAN-25 | Clean Trap | None | None | TN | 0.008 |

