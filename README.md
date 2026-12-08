# TLS Certificate Inventory

A Windows PowerShell script that collects TLS certificate details and
generates reports showing the service, issuer, purpose, and expiration date.

## Run modes

- `-TestEndpoint` checks one known HTTPS service.
- Running without a switch checks the configured VLAN ranges.
- `-InstallDaily` registers the daily Windows scheduled task.

Reports are saved in timestamped folders under `%USERPROFILE%\CertificateReports`.

## Project status

Single-endpoint testing and the two-VLAN scope preview are complete.
The first live VLAN inventory is pending confirmation from Professor Renner.
