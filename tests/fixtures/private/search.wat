(module
  ;; One fresh instance per call. Arguments are allocated from 1024.
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
    (global.get $next)
    (global.set $next (i32.add (global.get $next) (local.get 3))))

  (data (i32.const 64) "ok")
  (data (i32.const 72) "search")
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
    ;; One tool command (variant index 3), binding "search", empty payload.
    (i32.store (i32.const 44) (i32.const 80))
    (i32.store (i32.const 48) (i32.const 1))
    (i32.store (i32.const 80) (i32.const 3))
    (i32.store (i32.const 84) (i32.const 72))
    (i32.store (i32.const 88) (i32.const 6))
    (i32.const 16))

  (func (export "cabi_post_moltbunker:runtime/handler@0.1.0#handle") (param i32)))
