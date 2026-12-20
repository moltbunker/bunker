(module
  ;; One fresh instance per call. Arguments are allocated from 1024.
  (memory (export "memory") 34)
  (global $next (mut i32) (i32.const 1024))
  (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
    (global.get $next)
    (global.set $next (i32.add (global.get $next) (local.get 3))))

  (data (i32.const 64) "ok")
  (func (export "moltbunker:runtime/handler@0.1.0#handle")
    (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)
    (param $revision i64) (param $state i32) (param $size i32) (result i32)
    ;; The result record starts at 16. A public readiness probe gets "ok".
    (if (i64.eqz (local.get $revision))
      (then
        (i32.store (i32.const 32) (i32.const 1))
        (i32.store (i32.const 36) (i32.const 64))
        (i32.store (i32.const 40) (i32.const 2))
        (return (i32.const 16))))
    ;; Return Some(snapshot ++ "x") in fresh space beginning at page 17.
    (memory.copy (i32.const 1114112) (local.get $state) (local.get $size))
    (i32.store8 (i32.add (i32.const 1114112) (local.get $size)) (i32.const 120))
    (i32.store (i32.const 20) (i32.const 1))
    (i32.store (i32.const 24) (i32.const 1114112))
    (i32.store (i32.const 28) (i32.add (local.get $size) (i32.const 1)))
    (i32.const 16))

  (func (export "cabi_post_moltbunker:runtime/handler@0.1.0#handle") (param i32)))
