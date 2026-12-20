;; Static handler for agent.wit. The packer replaces the one empty passive
;; segment with u32le(manifest length), manifest JSON and public file bytes.
;; Data never becomes executable code. Every call uses a fresh instance.
(module
  (memory (export "memory") 9 9)
  (global $next (mut i32) (i32.const 128))
  (data $package "")
  (func (export "cabi_realloc") (param $old i32) (param $oldlen i32)
    (param $align i32) (param $size i32) (result i32) (local $p i32)
    (if (i32.or (local.get $old) (local.get $oldlen)) (then unreachable))
    (local.set $p (i32.and (i32.add (global.get $next) (i32.const 15)) (i32.const -16)))
    (if (i32.gt_u (local.get $size) (i32.sub (i32.const 327680) (local.get $p))) (then unreachable))
    (global.set $next (i32.add (local.get $p) (local.get $size)))
    (local.get $p))
  (func (export "moltbunker:runtime/handler@0.1.0#handle")
    (param i32 i32) (param $kind i32) (param $route i32) (param $routeLen i32)
    (param $ptr i32) (param $len i32) (param i32 i32 i32 i64 i32 i32) (result i32)
    (local $offset i32) (local $count i32) (local $manifest i32)
    ;; Default to the unsupported error variant.
    (i32.store (i32.const 0) (i32.const 1))
    (if (i32.ne (local.get $kind) (i32.const 3)) (then (return (i32.const 0))))
    (if (i32.ne (local.get $routeLen) (i32.const 4)) (then (return (i32.const 0))))
    (if (i32.ne (i32.load (local.get $route)) (i32.const 0x65746973)) (then (return (i32.const 0))))
    (memory.init $package (i32.const 64) (i32.const 0) (i32.const 4))
    (local.set $manifest (i32.load (i32.const 64)))
    (if (i32.eq (local.get $len) (i32.const 8))
      (then
        (if (i64.ne (i64.load (local.get $ptr)) (i64.const 0x74736566696e616d)) (then (return (i32.const 0))))
        (local.set $offset (i32.const 4))
        (local.set $count (local.get $manifest)))
      (else
        ;; R followed by a little-endian file-area offset and length.
        (if (i32.ne (local.get $len) (i32.const 9)) (then (return (i32.const 0))))
        (if (i32.ne (i32.load8_u (local.get $ptr)) (i32.const 82)) (then (return (i32.const 0))))
        (local.set $offset (i32.load offset=1 (local.get $ptr)))
        (local.set $count (i32.load offset=5 (local.get $ptr)))
        (if (i32.gt_u (local.get $offset) (i32.const 66060288)) (then (return (i32.const 0))))
        (if (i32.gt_u (local.get $count) (i32.const 131072)) (then (return (i32.const 0))))
        (local.set $offset (i32.add (i32.add (local.get $manifest) (i32.const 4)) (local.get $offset)))))
    (memory.init $package (i32.const 327680) (local.get $offset) (local.get $count))
    ;; ok, next-state=None, reply=Some(bytes), effects=[]
    (i32.store (i32.const 0) (i32.const 0))
    (i32.store (i32.const 16) (i32.const 1))
    (i32.store (i32.const 20) (i32.const 327680))
    (i32.store (i32.const 24) (local.get $count))
    (i32.const 0))
  (func (export "cabi_post_moltbunker:runtime/handler@0.1.0#handle") (param i32))
)
