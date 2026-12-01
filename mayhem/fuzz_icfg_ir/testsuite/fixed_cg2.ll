
@gp = global ptr null
declare ptr @malloc(i64)
declare void @free(ptr)
declare i32 @source()
declare void @sink(i32)
define internal i32 @inc(i32 %x) {
  %r = add i32 %x, 1
  ret i32 %r
}
define internal i32 @dec(i32 %x) {
  %r = sub i32 %x, 1
  ret i32 %r
}
define i32 @apply(ptr %fp, i32 %v) {
  %r = call i32 %fp(i32 %v)
  ret i32 %r
}
define i32 @main() {
entry:
  %a = alloca ptr
  %m = call ptr @malloc(i64 4)
  store ptr %m, ptr %a
  store ptr %m, ptr @gp
  %l = load ptr, ptr %a
  %s = call i32 @source()
  store i32 %s, ptr %l
  %v = load i32, ptr %m
  %r1 = call i32 @apply(ptr @inc, i32 %v)
  %r2 = call i32 @apply(ptr @dec, i32 %r1)
  call void @sink(i32 %r2)
  call void @free(ptr %m)
  ret i32 0
}
