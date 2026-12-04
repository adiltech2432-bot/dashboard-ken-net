# Royal Model 3 dashboard review

Review date: 2026-12-04
Target: the authenticated KEN-NET dashboard on the Contabo VPS.

## Findings and changes

| Area | Finding | Change |
| --- | --- | --- |
| Sign-in | The full logo sat on a square dark image against the light card, leaving a visible hard edge. The small English kicker also conflicted with the Arabic form, the password label had weak contrast, and the empty error line reserved space. | Added a rounded dark logo tile, Arabic kicker, higher-contrast label and placeholder, tighter spacing, and hid the empty error message. |
| Sign-in accessibility | Chromium reported that the password form had no username field. | Added a visually hidden username field with the standard username autocomplete hint; the existing password-only authentication request is unchanged. |
| Overview | Resource gauges were vertically spread across a stretched grid row, and the activity list stretched the adjacent service panel, leaving excessive empty space. | Kept resource gauges together near the heading, tightened the disk/network details, and capped the recent-activity viewport while keeping it scrollable. Service shortcuts now stay grouped at the top of their card. |
| Account details | Detail rows inherited dark gray backgrounds from the former theme, lowering contrast on the new light surface; copy controls also looked unrelated to the current palette. | Added light, separated detail rows and consistent purple copy controls with readable labels and values. |

## Live review coverage

- Inspected the overview, create-account form, account table and account detail dialog, server settings, and event log.
- Rechecked the sign-in page at desktop and 390 px mobile width; the logo tile, label, password field, submit button, and secure note remain distinct, with no horizontal overflow or overlapping controls.
- Verified the account search returns the matching row and can be cleared.
- Confirmed the overview range selector changes its selected state and redraws the chart with live collected data.
- Confirmed service status, resource values, account counts, expiry information, and event rows were populated from the VPS.
- Checked the authenticated Chrome session console: no browser errors or warnings were recorded during the inspected routes.
- Confirmed the updated cache version and static files were served by the live dashboard while the service stayed active.
- Did not submit account creation, restart a service, suspend, renew, or delete an account during this visual review.

## Verification limits

The unauthenticated smoke-test context returns HTTP 401 for `/api/session`, which is the expected unauthenticated response; it is not an application exception. Account and service write actions were intentionally not triggered during the visual review, so this report covers their displayed forms and status, not a live mutation.
