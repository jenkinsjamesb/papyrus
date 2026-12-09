# papyrus

Stupid simple encryption of directories using
[age](https://github.com/FiloSottile/age) with SSH keys.

## Install

```sh
go install github.com/jenkinsjamesb/papyrus@latest
```

## Usage

For a directory to seal, it must contain a **Papyrusfile** formatted like an
OpenSSH **authorized_keys** file. Then, running `papyrus seal <dir>` will seal
the directory to an age file.

By default, `papyrus` will run `papyrus unseal -shell ./papyrus.age `, which
will create a shell in a temporary directory with the contents of the encrypted
blob. Exiting the shell will reseal the blob (assuming the Papyrusfile has not
been mangled) and delete the temporary directory.

Additional options can be seen with `papyrus -h`.

Adding SSH keys that can open the blob is as simple as adding the keys to the
Papyrusfile and re-sealing.

## Details

The encrypted blob is a gzip-compressed (best compression) tarball encrypted
with age SSH recipients.
