support_bundle_remote_roundtrip() {
  local host="$1" label="$2" remote_path="$3" out_dir="$4"
  sshx "$host" "sudo drlink system support-bundle '$remote_path'" \
    | tee "$out_dir/${label}.create.log" || return 1
  sshx "$host" "sudo test -f '$remote_path' && test \"\$(sudo stat -c %a '$remote_path')\" = 600" || return 1
  sshx "$host" "sudo tar -tzf '$remote_path' | head" >"$out_dir/${label}.members.log" || return 1
  sshx "$host" "sudo python3 - '$remote_path'" <<'PY'
import sys, tarfile
path = sys.argv[1]
forbidden = (
    'BEGIN ' + 'RSA PRIVATE KEY',
    'BEGIN ' + 'PRIVATE KEY',
    'BEGIN ' + 'OPENSSH PRIVATE KEY',
    'Enrollment Code:',
)
with tarfile.open(path, 'r:gz') as tf:
    names = tf.getnames()
    assert 'meta.json' in names, names
    assert 'manifest.json' in names, names
    for member in tf.getmembers():
        if not member.isfile():
            continue
        text = tf.extractfile(member).read().decode('utf-8', 'replace')
        for bad in forbidden:
            if bad in text:
                raise SystemExit('secret pattern %r in %s' % (bad, member.name))
        base = member.name.rsplit('/', 1)[-1]
        if base.endswith('.key') or base == 'server_token':
            raise SystemExit('forbidden member %s' % member.name)
print('ok', len(names), 'members')
PY
}
