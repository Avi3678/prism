# Security bug: The PDF download works for invoices from other workspaces

Affected route: `/invoices/<id>/pdf`

A signed-in user from the other workspace downloaded the PDF of an invoice that is not theirs, by changing the number in `/invoices/<id>/pdf`. The PDF lists the customer, their billing email and the amount due.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
