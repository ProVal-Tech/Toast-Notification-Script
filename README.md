# Toast Notification Script

## Current version: 4.1

`New-ToastNotification.ps1` is the notification engine that shows rich toast notifications to the signed-in user on Windows 10 and Windows 11. It reads every setting from an XML configuration file: the scenario, the text, the images and up to three action buttons.

The engine is normally deployed and scheduled by `Invoke-ToastNotification.ps1`, which builds the XML configuration, copies the engine into each user's profile and creates the scheduled task that runs it as the user. It can also be run on its own in a user session.

Download the complete package (engine and default images): <https://github.com/ProVal-Tech/Toast-Notification-Script/blob/master/ToastNotificationScript.zip>

This script is a fork of the [Windows 10 Toast Notification Script](https://www.imab.dk/windows-10-toast-notification-script/) by imab.dk.

# Requirements

- Windows 10 or Windows 11 workstation. Servers are not supported.
- Windows PowerShell 5.0 or later. PowerShell 7 is not supported, because it cannot load the Windows Runtime notification types.
- Must run as the signed-in user. Toast notifications can only be shown in the user session, so the script stops with an error when it runs as SYSTEM.
- Internet access only when the configuration file or an image is given as a URL.
- Active Directory access only for the `ADPasswordExpiration` scenario and the `GreetGivenName` option.
- Optional: `SilentLauncher.exe`, so the action buttons run without flashing a console window. See [SilentLauncher](#silentlauncher).

# Package Contents

| Item | Purpose |
| ---- | ------- |
| `New-ToastNotification\New-ToastNotification.ps1` | The notification engine |
| `New-ToastNotification\Images\` | Default images, including `ToastLogoImageDefault.jpg` and `ToastHeroImageDefault.jpg`, and any other images that can be referenced by file name |

# How It Runs

## Working Directory

The working directory is the folder above the one the script runs from. Everything the engine writes goes there: the log, the action button `.cmd` files, downloaded images and the Learn More and reboot stamp files.

When `Invoke-ToastNotification.ps1` deploys the engine, the user's copy runs from `%LOCALAPPDATA%\_Automation\Script\New-ToastNotification\New-ToastNotification\`, so the working directory is `%LOCALAPPDATA%\_Automation\Script\New-ToastNotification`. Everything stays in the user's own profile, and nothing in `ProgramData` is needed.

## SilentLauncher

The action buttons are registered as protocol handlers that start a `.cmd` file. To start them without a console window, the engine uses `SilentLauncher.exe`. It looks for it in this order:

1. `%LOCALAPPDATA%\_Automation\App\SilentLauncher\SilentLauncher.exe`, the verified copy `Invoke-ToastNotification.ps1` stages for the user.
2. `SilentLauncher.exe` in the working directory.

The engine never downloads `SilentLauncher.exe` itself. When neither copy exists, the protocol handlers start the `.cmd` files directly, the Run Script handler starts the script with a hidden `powershell.exe`, and a console window may flash briefly.

# Process

1. **Initialization** - Sets the TLS policy to TLS 1.2/1.3. Creates `HKCU:\SOFTWARE\ToastNotificationScript` and the working directory when they are missing.
2. **Environment checks** - Stops when the operating system is not a Windows 10 or 11 workstation, or when the script runs as SYSTEM. Turns on toast notifications for the user (`ToastEnabled` under `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications`) when they are off, and restarts the user's Windows Push Notification service.
3. **Configuration loading** - Loads the XML configuration from `-Config`: a local path, a file share path or a URL. Without `-Config`, it uses `config-toast.xml` next to the script.
4. **Validation** - Checks the configuration for combinations that cannot work together (see [Conflicting Options](#conflicting-options)), for a `ToastRunPSScript` action without a script path or with a script that does not exist, and for a `ToastLearnMore` action without a URL. Any of these ends the run without a toast.
5. **Notification app** - Registers the custom notification app, or makes sure the Windows PowerShell app may show notifications, depending on the configuration.
6. **Frequency limit** - With `LimitToastToRunEveryMinutes`, ends the run when the toast was shown more recently than the configured number of minutes.
7. **Images** - Resolves the logo and hero images. See [Images](#images).
8. **Action buttons** - With `CreateScriptsAndProtocols`, writes the `.cmd` files and registers the `ToastReboot`, `ToastRunPSScript` and `ToastLearnMore` protocols for the user. See [Action Buttons](#action-buttons).
9. **Scenario checks** - Checks the AD password expiry, the pending reboot registry keys or the device uptime, when that scenario is enabled.
10. **Toast content** - Builds the toast from the configured text and buttons, and adds the deadline, the pending reboot text, the password expiry date or the uptime text when they are enabled.
11. **Reboot acknowledgement** - When the user clicked the reboot button less than 15 minutes ago, ends the run without a toast, because the restart is in progress.
12. **Display** - Shows the toast when the conditions of the enabled scenario are met. See [Scenarios](#scenarios).
13. **Learn More** - When action button 2 is enabled, watches for a Learn More click for up to 600 seconds and shows the toast once more the first time it is clicked.

# Configuration File

The configuration is an XML file with a `Configuration` root element holding `Feature`, `Option` and `Text` elements, and one element per language holding the text.

## Features

| Feature | Attribute | Description |
| ------- | --------- | ----------- |
| `Toast` | `Enabled` | Must be `True`, or the run ends without a toast. |
| `PendingRebootUptime` | `Enabled` | Shows the toast only when the device uptime is greater than `MaxUptimeDays`. |
| `PendingRebootCheck` | `Enabled` | Shows the toast only when Windows reports a pending reboot (`Component Based Servicing\RebootPending` or `WindowsUpdate\Auto Update\RebootRequired`). |
| `ADPasswordExpiration` | `Enabled` | Shows the toast only when the user's AD password expires within `ADPasswordExpirationDays` days. |

## Options

| Option | Attributes | Description |
| ------ | ---------- | ----------- |
| `MaxUptimeDays` | `Value` | Uptime in days above which the `PendingRebootUptime` toast is shown. |
| `ADPasswordExpirationDays` | `Value` | Number of days before the password expires that the `ADPasswordExpiration` toast starts. |
| `PendingRebootUptimeText` | `Enabled` | Adds the `PendingRebootUptimeText` text and the current uptime to the toast. |
| `PendingRebootCheckText` | `Enabled` | Adds the `PendingRebootCheckText` text to the toast. |
| `ADPasswordExpirationText` | `Enabled` | Adds the `ADPasswordExpirationText` text and the expiry date to the toast. |
| `Deadline` | `Enabled`, `Value` | Adds `DeadlineText` and the date in `Value`, shown in the user's regional date and time format. |
| `DynamicDeadline` | `Enabled` | Kept for compatibility. It cannot be enabled together with `Deadline` and has no other effect in this version. |
| `CreateScriptsAndProtocols` | `Enabled` | Writes the action button `.cmd` files and registers their protocols. Required for the reboot, Learn More and Run Script buttons to work. |
| `LimitToastToRunEveryMinutes` | `Enabled`, `Value` | Skips the toast when it was shown less than `Value` minutes ago. |
| `CustomNotificationApp` | `Enabled`, `Value` | Shows the toast under a custom app named `Value`. |
| `UsePowershellApp` | `Enabled` | Shows the toast under the Windows PowerShell app. Enable this or `CustomNotificationApp`, not both. |
| `CustomAudio` | `Enabled` | Reads `CustomAudioTextToSpeech` aloud after the toast is shown. |
| `LogoImageName` | `Value` | Logo image: a URL, a local path or a file name in the `Images` folder. |
| `HeroImageName` | `Value` | Hero image at the top of the toast, given the same way as the logo. |
| `ActionButton1`, `ActionButton2`, `ActionButton3` | `Enabled` | Shows the matching action button. |
| `DismissButton` | `Enabled` | Shows the dismiss button. |
| `SnoozeButton` | `Enabled` | Shows the snooze button and the snooze time list (15 or 30 minutes, 1, 4 or 8 hours). Replaces the button layout with action button 1, snooze and dismiss. |
| `Scenario` | `Type` | Toast scenario, for example `reminder`. See [Toast Behaviour](#toast-behaviour). |
| `Action1`, `Action2`, `Action3` | `Value` | Protocol each action button starts. See [Action Buttons](#action-buttons). |

## Text Options

| Text option | Attribute | Description |
| ----------- | --------- | ----------- |
| `GreetGivenName` | `Enabled` | Replaces `HeaderText` with a greeting for the time of day and the user's given name, taken from Active Directory or the last signed-in display name. |
| `MultiLanguageSupport` | `Enabled` | Uses the text element that matches the user's culture, for example `nl-NL`, and falls back to `en-US` when there is none. Without it, `en-US` is always used. |

## Text

Each language element, for example `<en-US>`, holds `Text` elements by name:

| Name | Used for |
| ---- | -------- |
| `AttributionText` | Small attribution line, for example a company name or website |
| `HeaderText` | First line of the toast, unless `GreetGivenName` replaces it |
| `TitleText` | Title line |
| `BodyText1`, `BodyText2` | Body text |
| `ActionButton1`, `ActionButton2`, `ActionButton3`, `DismissButton`, `SnoozeButton` | Button captions |
| `SnoozeText` | Caption of the snooze time list |
| `DeadlineText` | Caption shown before the deadline |
| `GreetMorningText`, `GreetAfternoonText`, `GreetEveningText` | Greetings used with `GreetGivenName` |
| `MinutesText`, `HourText`, `HoursText` | Units in the snooze time list |
| `ComputerUptimeText`, `ComputerUptimeDaysText` | Uptime line of the `PendingRebootUptimeText` option |
| `PendingRebootUptimeText`, `PendingRebootCheckText`, `ADPasswordExpirationText` | Scenario text added by the matching option |
| `CustomAudioTextToSpeech` | Text read aloud with `CustomAudio` |

## Example Configuration

```xml
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <Feature Name="Toast" Enabled="True" />
    <Feature Name="PendingRebootUptime" Enabled="False" />
    <Feature Name="PendingRebootCheck" Enabled="False" />
    <Feature Name="ADPasswordExpiration" Enabled="False" />
    <Option Name="MaxUptimeDays" Value="30" />
    <Option Name="ADPasswordExpirationDays" Value="7" />
    <Option Name="Deadline" Enabled="True" Value="2026-12-31 17:00:00" />
    <Option Name="CreateScriptsAndProtocols" Enabled="True" />
    <Option Name="CustomNotificationApp" Enabled="True" Value="IT Notifications" />
    <Option Name="UsePowershellApp" Enabled="False" />
    <Option Name="LogoImageName" Value="ToastLogoImageDefault.jpg" />
    <Option Name="HeroImageName" Value="ToastHeroImageDefault.jpg" />
    <Option Name="ActionButton1" Enabled="True" />
    <Option Name="ActionButton2" Enabled="True" />
    <Option Name="ActionButton3" Enabled="False" />
    <Option Name="DismissButton" Enabled="True" />
    <Option Name="SnoozeButton" Enabled="False" />
    <Option Name="Scenario" Type="reminder" />
    <Option Name="Action1" Value="ToastReboot:" />
    <Option Name="Action2" Value="ToastLearnMore:https://www.provaltech.com" />
    <Option Name="Action3" Value="" />
    <Text Option="GreetGivenName" Enabled="True" />
    <en-US>
        <Text Name="ActionButton1">Reboot Now</Text>
        <Text Name="ActionButton2">Learn More</Text>
        <Text Name="DismissButton">Dismiss</Text>
        <Text Name="AttributionText">www.provaltech.com</Text>
        <Text Name="HeaderText">A message from IT</Text>
        <Text Name="TitleText">Your computer needs a restart</Text>
        <Text Name="BodyText1">Updates were installed and a restart is needed to finish them.</Text>
        <Text Name="BodyText2">Save your work and click Reboot Now.</Text>
        <Text Name="DeadlineText">Your deadline is:</Text>
        <Text Name="GreetMorningText">Good morning</Text>
        <Text Name="GreetAfternoonText">Good afternoon</Text>
        <Text Name="GreetEveningText">Good evening</Text>
    </en-US>
</Configuration>
```

## Conflicting Options

The run ends without a toast when the configuration enables any of these together:

- More than one of `PendingRebootUptime`, `PendingRebootCheck` and `ADPasswordExpiration`.
- More than one of `PendingRebootUptimeText`, `PendingRebootCheckText` and `ADPasswordExpirationText`, or a text option that belongs to another scenario (`PendingRebootCheck` with `PendingRebootUptimeText`, or `PendingRebootUptime` with `PendingRebootCheckText`).
- `CustomNotificationApp` and `UsePowershellApp`.
- `Deadline` and `DynamicDeadline`.
- `SnoozeButton` with `ActionButton2`, `ActionButton3` or any of the three scenario text options.
- `ActionButton3` and `Deadline`.

# Scenarios

| Enabled feature | The toast is shown when |
| --------------- | ----------------------- |
| `PendingRebootUptime` | The device uptime in days is greater than `MaxUptimeDays` |
| `PendingRebootCheck` | A pending reboot is found in the registry |
| `ADPasswordExpiration` | The AD password expires within `ADPasswordExpirationDays` days |
| None of these | Always (a generic notification) |

When the condition of the enabled scenario is not met, the run ends without a toast.

# Action Buttons

Each action button starts a protocol. With `CreateScriptsAndProtocols` enabled, the engine registers the protocols under `HKCU:\Software\Classes` and writes their `.cmd` files to the working directory on every run.

| Action value | Protocol | What the button does |
| ------------ | -------- | -------------------- |
| `ToastReboot:` | `ToastReboot` | Writes `ToastRebootAcknowledged.txt`, removes the notification from the Notification Center and restarts the computer at once (`shutdown /r /t 0 /f`). |
| `ToastLearnMore:<URL>` | `ToastLearnMore` | Opens the URL in the default browser and adds a line to `learn-more.txt`. Use it on action button 2: the engine then shows the toast once more the first time the button is clicked within 600 seconds. |
| `ToastRunPSScript:<path>.ps1` | `ToastRunPSScript` | Runs the PowerShell script at that path as the user. Use it on action button 3. The script must exist when the engine runs. `Invoke-ToastNotification.ps1` points it at a signed helper that writes a signal file for its Run Script task. |

The dismiss and snooze buttons are handled by Windows and need no protocol.

The protocol handlers start their `.cmd` file through `SilentLauncher.exe` when it is available (see [SilentLauncher](#silentlauncher)).

# Images

`LogoImageName` and `HeroImageName` accept three kinds of value:

| Value | Handling |
| ----- | -------- |
| URL (`http://` or `https://`) | Downloaded to the working directory as `ToastLogoImage.jpg` or `ToastHeroImage.jpg`. When the image cannot be downloaded, the default image from the `Images` folder is used. |
| Full local or UNC path | Used when the file exists. When it does not, a warning is logged and the toast has no image in that place. |
| File name | Taken from the `Images` folder next to the engine, for example `ToastLogoImageDefault.jpg`. A relative path that exists is used as it is. |

Local images are passed to Windows as escaped `file:///` URIs, so a profile path that contains spaces still works.

`Invoke-ToastNotification.ps1` resolves, downloads and verifies the images itself and writes their local copies into the configuration, so the engine normally receives local files only.

# Toast Behaviour

- **Identity** - The toast carries a tag and group taken from the configuration file name, so a new toast for the same configuration replaces the earlier one in the Notification Center.
- **Duplicate suppression** - When the same toast was shown less than 120 seconds ago, a second run is skipped. Task Scheduler starts one instance per signed-in session when a task runs for a group, so two instances can start within seconds of each other.
- **Expiry** - The toast is removed at the next restart (Windows 10 1903 and later) and dropped from the Notification Center after 8 hours.
- **Reboot scenario** - When `Scenario` is `reminder` and action button 1 is the reboot button, the scenario is changed to `incomingCall`, so the toast does not come back after the restart.
- **Restart in progress** - For 15 minutes after the user clicked the reboot button, the toast is not shown again.
- **Last run time** - The time the toast was last shown is stored as `LastRunTime` under `HKCU:\SOFTWARE\ToastNotificationScript`, for `LimitToastToRunEveryMinutes`.

# Payload Usage

Show a toast from a configuration file in the working directory, as the scheduled task of `Invoke-ToastNotification.ps1` does:

```powershell
.\New-ToastNotification.ps1 -Config "$env:LOCALAPPDATA\_Automation\Script\New-ToastNotification\config-toast-generic.xml"
```

Show a toast from a configuration file on a file share:

```powershell
.\New-ToastNotification.ps1 -Config '\\fileserver\share\Toast\config-toast.xml'
```

Show a toast from a configuration file hosted online:

```powershell
.\New-ToastNotification.ps1 -Config 'https://content.example.com/toast/config-toast.xml'
```

Show a toast from `config-toast.xml` next to the script:

```powershell
.\New-ToastNotification.ps1
```

# Parameters

| Parameter | Required | Default | Type | Description |
| --------- | -------- | ------- | ---- | ----------- |
| `Config` | False | `config-toast.xml` next to the script | String | Path to the XML configuration file: a local path, a file share path or a URL. |

# Output

## Log

`ToastNotification.log` in the working directory, for example `%LOCALAPPDATA%\_Automation\Script\New-ToastNotification\ToastNotification.log`. The log starts again when it grows beyond 5 MB. When the engine is deployed by `Invoke-ToastNotification.ps1`, its staging task adds the user's log to `C:\ProgramData\_Automation\Script\New-ToastNotification\ToastNotification.log` and removes it from the user folder.

## Files

Written to the working directory:

| File | Purpose |
| ---- | ------- |
| `ToastReboot.cmd`, `ToastRunPSScript.cmd`, `ToastLearnMore.cmd` | Action button handlers |
| `learn-more.txt` | Written when Learn More is clicked; removed before each toast |
| `ToastRebootAcknowledged.txt` | Written when the reboot button is clicked |
| `ToastLogoImage.jpg`, `ToastHeroImage.jpg` | Images downloaded from a URL |

`%LOCALAPPDATA%\ToastShown-<identity>.txt` holds the time the toast was last shown, for duplicate suppression.

## Registry (current user)

| Key | Values |
| --- | ------ |
| `HKCU:\SOFTWARE\ToastNotificationScript` | `LastRunTime`, `ScriptsAndProtocolsVersion` (the engine version that last wrote the protocols, `4.1`) |
| `HKCU:\Software\Classes\ToastReboot`, `\ToastRunPSScript`, `\ToastLearnMore` | Protocol handlers of the action buttons |
| `HKCU:\Software\Classes\AppUserModelId\Toast.Custom.App` | Custom notification app (`CustomNotificationApp`) |
| `HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings\<app>` | Notification settings of the app the toast is shown under |
| `HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications` | `ToastEnabled`, set to `1` when toast notifications were off |

## Exit Behaviour

| Result | Exit |
| ------ | ---- |
| Toast shown, scenario condition not met, toast shown too recently (`LimitToastToRunEveryMinutes`), or a restart in progress | Ends normally |
| Unsupported operating system, missing or unreadable configuration, `Toast` not enabled, conflicting options, or a missing script or URL for an action | Exit code 1 |
| Running as SYSTEM | Throws an error |

# Version History

## 4.1

- Designed to run from the copy `Invoke-ToastNotification.ps1` stages in the user's profile. The working directory is the folder above the script's folder, so the log, the action button files and downloaded images stay in the user's profile.
- Uses the `SilentLauncher.exe` staged in `%LOCALAPPDATA%\_Automation\App\SilentLauncher`, or the one in the working directory, and no longer downloads it.
- Without `SilentLauncher.exe`, the protocol handlers start the `.cmd` files directly and the Run Script handler uses a hidden `powershell.exe`, so the buttons still work.
- The `SilentLauncher.exe` path in the protocol handlers is quoted, and local images are passed as escaped `file:///` URIs, so profile paths with spaces work.

## 4.0

- ProVal fork focused on the core notification scenarios. The ConfigMgr integration and OS upgrade features of the original script were removed.
- Action buttons run through `SilentLauncher.exe`, Learn More shows the toast once more when clicked, and `ToastRunPSScript` runs a PowerShell script from a button.
