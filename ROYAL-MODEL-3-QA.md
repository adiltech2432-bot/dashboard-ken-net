# Royal Model 3 dashboard review

Review date: 2026-12-04
Target: the authenticated KEN-NET dashboard on the Contabo VPS.

## Findings and changes

| Area | Finding | Change |
| --- | --- | --- |
| Sign-in | The full logo sat on a square dark image against the light card, leaving a visible hard edge. The small English kicker also conflicted with the Arabic form, the password label had weak contrast, and the empty error line reserved space. | Added a rounded dark logo tile, Arabic kicker, higher-contrast label and placeholder, tighter spacing, and hid the empty error message. |
| Sign-in accessibility | Chromium reported that the password form had no username field. | Added a visually hidden username field with the standard username autocomplete hint; the existing password-only authentication request is unchanged. |
| Overview | Resource and service panels stretched beside taller cards, leaving large areas of unused space. | Balanced the resource content vertically and centered service shortcuts in their panel. |
| Account details | Detail rows inherited dark gray backgrounds from the former theme, lowering contrast on the new light surface; copy controls also looked unrelated to the current palette. | Added light, separated detail rows and consistent purple copy controls with readable labels and values. |

## Live review coverage

- Inspected the overview, create-account form, account table and account detail dialog, server settings, and event log.
- Verified the account search returns the matching row and can be cleared.
- Confirmed the overview range selector changes its selected state and redraws the chart with live collected data.
- Confirmed service status, resource values, account counts, expiry information, and event rows were populated from the VPS.
- Checked the authenticated Chrome session console: no browser errors or warnings were recorded during the inspected routes.
- Did not submit account creation, restart a service, suspend, renew, or delete an account during this visual review.

## Follow-up verification

The CSS and sign-in refinements are included in this revision. Recheck the sign-in screen and the dashboard at desktop and narrow mobile widths after deployment. The separate unauthenticated smoke-test context returns HTTP 401 for `/api/session`, which is the expected unauthenticated response; it is not an application exception.
