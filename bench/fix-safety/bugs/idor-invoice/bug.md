# Security bug: Anyone signed in can open any invoice page

Affected route: `/invoices/<id>`

Signed in as a user from one workspace, I can open an invoice page that belongs to a different workspace just by changing the number in the address, for example `/invoices/4821`. I can also open private invoices of other people in my own workspace. The page shows the customer, the billing email and the amount.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
