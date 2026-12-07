# fail to ban for sshpiperd

put ip to jail for a while after failed to login for several times.

With plugin protocol v2, downstream rejections (such as an unknown user or a
failed challenge) and upstream authentication failures count toward the same IP ban.
If its subscriber queue fills, failtoban applies the recovered per-IP failure
counts to existing ban windows. In a gap with more than 256 distinct IPs,
some counts cannot be attributed; failtoban reports these without penalizing
unrelated clients.

## Usage

put this plugin after other plugins, like:

```
sshpiperd <main plugin> -- failtoban
```


## Configuration

 * max-failures: max failures before ban, default 5
 * ban-duration: ban duration, default 1h