# Remaining MAK Tool

## Description

Microsoft has made the Volume Activation Management Tool to check license usage. For MAK (Multiple Activation Keys) you can view how many activations are remaining. Since we didn't want to start the tool every morning, I started debugging the application and made this thingy.

## Dependencies

This tool requires Python 3.9+, lxml and requests:

```
$ pip install -r requirements.txt
```

## Usage

Standalone tool:
```$ python3 mak.py product_key_id```

Nagios check:
```$ python3 check_mak.py product_key_id warning_limit critical_limit```

The Nagios check also outputs performance data (`activations=<n>;<warn>;<crit>;0`).

## TLS verification

The activation service uses a certificate issued by the *Microsoft Root Certificate Authority 2011*, which is not part of the public CA bundles, so certificate verification is disabled by default. To enable it, save that root certificate as a PEM file and point `MAK_CA_BUNDLE` at it:

```
$ MAK_CA_BUNDLE=/path/to/microsoft-root-2011.pem python3 mak.py product_key_id
```

## Nagios command example

```
define command {
    command_name    check-mak-remaining
    command_line    /usr/local/lib/nagios/plugins/check_mak.py $ARG1$ $ARG2$ $ARG3$
}
```
