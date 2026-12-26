# NzKey Vault

**[Open the official website](https://sornisith.github.io/nzkey-vault/)**

![Official website](images/tag-official.svg)

NzKey Vault is a website for owners of an nzPkey security key. It lets you:

- **View** the passkeys on your key
- **See** the 2-step sign-in codes on your key, and add new ones
- **Back up** your passkeys to one encrypted file on your computer
- **Restore** them to a new key

There is no account, no server and no cloud storage. The page runs in your browser and talks to the key over USB.

To update the firmware of your key, use **[NzKey Flash](https://sornisith.github.io/nzkey-flash/)**.

![The list of passkeys on a key](images/passkeys.png)

*Example with demo accounts.*

## Is this the official website?

The only official address is:

```
https://sornisith.github.io/nzkey-vault/
```

**Check the address bar first, then the tag at the top of the page.**

| Tag | Meaning | What to do |
| --- | --- | --- |
| ![Official website](images/tag-official.svg) | Signed by us, and opened at the address it was signed for | Compare the address, then continue |
| ![Not the official website](images/tag-not-official.svg) | Our signed files, copied to another address | Close the page. The key cannot connect |
| ![Warning: This is a copy site](images/tag-copy.svg) | Not signed, for example a test copy | Do not connect a key that you use |

> [!WARNING]
> A tag alone is not proof. Someone can change the code and show a green tag on a fake website. They cannot use our address, so **always check the address bar**.

### The official website

![The official website with a green tag and the official address](images/site-official.png)

### Our files at another address

![A copy at another address with a red tag and no way to connect a key](images/site-not-official.png)

### A copy without a signature

![An unsigned copy with an orange warning tag](images/site-copy.png)

## How to use it

You need Chrome or Edge on a computer, and an nzPkey key. Firefox and Safari cannot connect to USB keys. Backup and restore need key firmware built after 26 December 2026. If yours is older, the page tells you.

1. Open the official website, plug in your key and select **Connect key**.
2. Enter your PIN to see your passkeys. Select **2-step codes** to see your sign-in codes.
3. Select **Back up**, or connect a new key and select **Restore**.
4. When the page asks, unplug the key, plug it in again and hold its button for 10 seconds.

Only do step 4 if you started the backup or restore yourself.

**Keep your backup password safe.** Nobody can recover it, and anyone with the file and the password can use your passkeys.

**Not in the backup:** your PIN, 2-step codes, and security-key logins that are not in the list.

## Check it yourself

- **Your data stays on your computer.** The start of [index.html](index.html) has the rule `connect-src 'none'`, which tells the browser to block connections from the page.
- **The code is readable.** It is not compressed. The backup and its encryption are in [vault.js](vault.js).
- **The files are signed.** With [Node.js](https://nodejs.org) 22 or later, this compares every file of the website with our signature:

  ```sh
  git clone https://github.com/SORNISITH/nzkey-vault
  cd nzkey-vault
  node verify/release.mjs verify https://sornisith.github.io/nzkey-vault/ verify/signer.pem
  ```

Signing key fingerprint (SHA-256):

```
4dbad5e6 25b33ca9 aa992028 198d2abc 8fc4e6ab e8558e03 80d63a85 d5fef3b1
```

This repository has the website only. The firmware of the key is not part of it.

## License

[GNU AGPL v3](LICENSE)
