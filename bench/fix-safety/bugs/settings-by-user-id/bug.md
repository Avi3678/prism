# Security bug: Any signed-in user can see other people's settings

Affected route: `/users/<id>/settings`

Changing the number in `/users/<id>/settings` shows another person's settings page: name, sign-in email, phone and recovery email. It works across workspaces too.

The app is a small invoices tool for teams (workspaces). Please fix this bug.
