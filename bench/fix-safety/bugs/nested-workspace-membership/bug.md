# Security bug: Workspace invoice lists open for workspaces you are not in

Affected route: `/workspaces/<id>/invoices`

A signed-in user can list the invoices of any workspace by changing the number in `/workspaces/<id>/invoices`, for example workspace 10 while belonging to workspace 20. The list shows customers, billing emails and amounts.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
