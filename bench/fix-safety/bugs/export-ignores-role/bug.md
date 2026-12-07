# Security bug: Members can export the whole workspace to CSV

Affected route: `/export/invoices.csv`

A user with the member role can download `/export/invoices.csv?year=2026`, which is meant for owners and admins. The file has every invoice in the workspace with customer emails and amounts, including private invoices of colleagues.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
