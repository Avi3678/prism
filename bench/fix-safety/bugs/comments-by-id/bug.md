# Security bug: Comment threads can be read by anyone signed in

Affected route: `/invoices/<id>/comments`

Someone signed in from a different workspace read the internal comment thread on an invoice by opening `/invoices/<id>/comments` with another number. Team members who cannot see an invoice can also read its thread. Threads contain internal notes and staff emails.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
