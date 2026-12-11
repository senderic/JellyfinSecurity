# Text-message sign-in

Text-message sign-in is opt-in for existing non-administrator profiles that use Jellyfin’s built-in password provider or JellyfinSecurity. Each enrolled phone number can sign into its assigned profile without a Jellyfin password. Several numbers can point to the same profile and share its watch history.

## Configuration

Create a [Twilio Verify service](https://www.twilio.com/docs/verify/api/service), obtain consent from each recipient, and provide these environment variables to the Jellyfin process:

| Variable | Value |
| --- | --- |
| `JELLYFIN_SMS_TWILIO_ACCOUNT_SID` | Twilio account SID |
| `JELLYFIN_SMS_TWILIO_AUTH_TOKEN` | Twilio authentication token |
| `JELLYFIN_SMS_TWILIO_SERVICE_SID` | Verify service SID |
| `JELLYFIN_SMS_CONTACTS` | JSON object with E.164 phone numbers as keys and existing Jellyfin user IDs as values |

For example, two fictional numbers assigned to one Jellyfin user:

```json
{
  "+12025550101": "b12fec8c-d986-467f-8204-3b2fcbbc1a53",
  "+12025550102": "b12fec8c-d986-467f-8204-3b2fcbbc1a53"
}
```

Find the user ID in the URL while editing the profile in Jellyfin's dashboard. Keep the credentials and real contact list in deployment secrets outside source control. Restart Jellyfin to apply changes. Invalid or duplicate mappings disable SMS sign-in. Use a dedicated Verify service, configure its messaging limits, and leave Verify Fraud Guard enabled.

## Sharing a profile with Google sign-in

A profile can also keep its existing Google sign-in. In the current Setup UI, use one Google provider entry per person. Give each entry a different callback slug and register both redirect URLs with Google. Both entries can use the same Google OAuth client. Leave automatic user creation and username matching off. While signed into the shared Jellyfin profile, use **Setup → Linked Sign-In Methods** to link each entry to the intended Google identity. Each person completes their own Google sign-in. Existing links can be removed individually in Setup.

## Signing in

Open the Jellyfin sign-in page over HTTPS and select **Sign in with a text message**. Enter your full international phone number and enter the code when it arrives. To sign in on a TV, complete this step in your phone's browser and approve the TV's [Quick Connect](https://jellyfin.org/docs/general/server/quick-connect/) code.

The verification proves control of the enrolled phone number. Enrolling a number lets its holder sign in using SMS alone, including if the profile uses a JellyfinSecurity second factor for password logins. SMS carries the risks of number reassignment and SIM swaps. Only enroll contacts you intend to grant access to the profile. Turn on Google's own security features if you also enable the existing Google sign-in flow.

To revoke a phone, remove its mapping and restart Jellyfin. Revoke any of that person's existing sessions in Jellyfin's Devices dashboard. Removing a phone stops new SMS logins, while existing Jellyfin sessions expire or are revoked through Jellyfin's normal session controls.
