# go-macos/authorization

macOS Authorization Services (`Security/Authorization.h`) from pure Go, no cgo
(purego). Ask for administrator rights through the system dialog (password or
Touch ID) and run one tool as root.

```go
ref, err := authorization.New()        // never shows a dialog
if err != nil { ... }
defer ref.Free()

if err := ref.AcquireAdmin(); err != nil { // the system dialog; blocks on the human
    // errors.Is(err, authorization.ErrCanceled) / ErrDenied
}
pipe, err := ref.Run("/path/to/tool", "--arg") // absolute path, runs as root
out, _ := io.ReadAll(pipe)                     // EOF = the tool exited
```

## Why the deprecated call

`Run` uses `AuthorizationExecuteWithPrivileges`, deprecated since macOS 10.7;
the header points to a launchd helper or SMAppService instead. Both of those
need a Developer ID signature (SMAppService fails with "Codesigning failure
-67028" outside a signed bundle). The call is still exported by the Security
framework on Darwin 27 (a test binds it, so a future macOS that drops it fails
the suite). A program with a signed identity should prefer the modern APIs.

## Limits to know

- The tool's **exit status is not available**; the tool must report its
  outcome on stdout, and the caller must verify the effect.
- The tool runs as root with an argv from the caller: **validate every
  argument in the tool**.
- `AcquireAdmin` blocks until a human answers. The interactive test is opt-in
  (`AUTHORIZATION_INTERACTIVE=1 go test -run TestInteractive -v .`) and is never
  run by CI.
- Off macOS every call returns `ErrUnsupported`.

BSD-3-Clause.
