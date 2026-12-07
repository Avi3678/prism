# Security bug: Private invoices can be opened through the share link route

Affected route: `/share/<token>`

The public share route `/share/<token>` is meant to show one invoice to anyone who has its link, but only for invoices that were made public. A signed-out visitor was able to open private invoices through it without having any link.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
