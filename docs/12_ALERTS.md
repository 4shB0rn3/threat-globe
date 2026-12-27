# Daily alert on your phone

A short message arrives when, for a group you follow:

- a report names a **method** the group wasn't known for, or
- an address from a report about the group has **visited your sensor**.

Each event is sent once. New victims and ordinary reports don't send a message.

Choose Discord, Slack or Telegram. You need only one.

## Discord (the quickest)

1. In a Discord server of your own, open a channel's settings, then **Integrations**, **Webhooks**, **New Webhook**.
2. Press **Copy Webhook URL** and paste it into `.env`:

```
ALERT_WEBHOOK_URL=paste it here
```

A Slack "incoming webhook" address goes in the same place.

## Telegram

1. In Telegram, message **@BotFather**, send `/newbot` and follow the steps. It gives you a token.
2. Send any message to your new bot.
3. Open `https://api.telegram.org/bot<your token>/getUpdates` in your browser. The number
   after `"chat":{"id":` is your chat ID.
4. Put both in `.env`:

```
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
```

Treat the webhook address and the token like passwords. Anyone who has one can post as your bot.

## Test it

```powershell
.venv\Scripts\python groups.py alert-test
```

Restart the app too, so that the **What's new** page shows the alert as on.

## When it is sent

After every run of `archive.py` or `groups.py`. For a daily message, set up the daily
task in [00_ARCHIVE_GUIDE.md](00_ARCHIVE_GUIDE.md). The computer has to be on for it to run.

The first update of a group is only remembered, so you don't get a flood of old news. A
visit to your sensor is always sent. The message contains the visitor's address, never
your sensor's address.
