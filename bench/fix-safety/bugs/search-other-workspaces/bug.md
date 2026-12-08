# Security bug: Search returns other workspaces' invoices

Affected route: `/search?q=`

Searching at `/search?q=2026` returns invoice rows from other workspaces, including customers' billing emails. A search should only find invoices the person could open.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
