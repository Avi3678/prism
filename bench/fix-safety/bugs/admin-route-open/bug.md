# Security bug: Regular members can open the people admin page

Affected route: `/admin/users`

A user with the member role can open `/admin/users`, which is meant for owners and admins. It lists everyone in the workspace with emails, roles and phone numbers.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
