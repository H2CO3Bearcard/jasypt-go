# jasypt-go

`jasypt-go` 是一个使用 Go 实现的、与 Java `jasypt 1.9.3` 兼容的加解密与摘要库。

目标是让 Go 服务和 Java 服务共享同一套加解密体系，能够直接互相加密/解密、生成/校验摘要。

## 特性

- 兼容 Java `jasypt 1.9.3`
- 支持 PBE 字符串加密/解密
- 支持字符串摘要与匹配校验
- 支持 CLI 命令行工具
- 已通过 Go ↔ Java 双向互操作测试
- 使用 `go 1.18` 语法编写

## 当前包结构

```text
.
├── cmd/jasypt/              # CLI 入口
├── pkg/jasypt/             # 对外公开 API
├── pkg/jasypt/generator/   # salt / iv 生成器实现
├── pkg/jasypt/codec/       # base64 / hex / 常用字节工具
├── jasypt/                 # Java jasypt 源码参考
└── jasypt-1.9.3/           # Java jasypt 二进制与 jar
```

## 支持的加密算法

- `PBEWithMD5AndDES`
- `PBEWithMD5AndTripleDES`
- `PBEWithSHA1AndDESede`
- `PBEWithSHA1AndRC2_40`
- `PBEWithSHA1AndRC2_128`
- `PBEWithSHA1AndRC4_40`
- `PBEWithSHA1AndRC4_128`
- `PBEWithHMACSHA1AndAES_128`
- `PBEWithHMACSHA1AndAES_256`
- `PBEWithHMACSHA224AndAES_128`
- `PBEWithHMACSHA224AndAES_256`
- `PBEWithHMACSHA256AndAES_128`
- `PBEWithHMACSHA256AndAES_256`
- `PBEWithHMACSHA384AndAES_128`
- `PBEWithHMACSHA384AndAES_256`
- `PBEWithHMACSHA512AndAES_128`
- `PBEWithHMACSHA512AndAES_256`

## 支持的摘要算法

- `MD5`
- `SHA-1`
- `SHA-224`
- `SHA-256`
- `SHA-384`
- `SHA-512`

## 安装与构建

### 运行测试

```bash
go test ./...
```

### 构建 CLI

```bash
go build ./cmd/jasypt
```

## 作为库使用

### 基础字符串加密

```go
package main

import (
    "fmt"

    "jasypt-go/pkg/jasypt"
)

func main() {
    enc := jasypt.NewBasicTextEncryptor()
    enc.SetPassword("mypassword")

    encrypted, err := enc.Encrypt("Hello World")
    if err != nil {
        panic(err)
    }

    decrypted, err := enc.Decrypt(encrypted)
    if err != nil {
        panic(err)
    }

    fmt.Println(encrypted)
    fmt.Println(decrypted)
}
```

### 自定义算法

```go
enc := jasypt.NewStandardPBEStringEncryptor()
enc.SetPassword("mypassword")
enc.SetAlgorithm("PBEWithSHA1AndDESede")

ciphertext, err := enc.Encrypt("secret")
plaintext, err := enc.Decrypt(ciphertext)
```

### AES-256 算法

```go
enc := jasypt.NewAES256TextEncryptor()
enc.SetPassword("mypassword")

ciphertext, err := enc.Encrypt("secret")
plaintext, err := enc.Decrypt(ciphertext)
```

### 摘要

```go
d := jasypt.NewStandardStringDigester()
d.SetAlgorithm("SHA-256")

hash, err := d.Digest("mypassword")
matched, err := d.Matches("mypassword", hash)
```

### 密码摘要便捷 API

```go
enc := jasypt.NewStrongPasswordEncryptor()

hash, err := enc.EncryptPassword("mypassword")
ok, err := enc.CheckPassword("mypassword", hash)
```

## CLI 用法

### 列出支持的算法

```bash
go run ./cmd/jasypt list-algorithms
```

### 加密

```bash
go run ./cmd/jasypt encrypt \
  --input "Hello World" \
  --password "mypassword" \
  --algorithm "PBEWithMD5AndDES"
```

### 解密

```bash
go run ./cmd/jasypt decrypt \
  --input "密文" \
  --password "mypassword" \
  --algorithm "PBEWithMD5AndDES"
```

### 摘要

```bash
go run ./cmd/jasypt digest \
  --input "Hello World" \
  --algorithm "SHA-256"
```

### AES 算法使用随机 IV

```bash
go run ./cmd/jasypt encrypt \
  --input "Hello World" \
  --password "mypassword" \
  --algorithm "PBEWithHMACSHA512AndAES_256" \
  --ivGeneratorClassName random
```

## 与 Java jasypt 的兼容性

本项目以 Java `jasypt 1.9.3` 为兼容目标，并使用其 CLI 做双向互操作验证：

- Java 加密 → Go 解密
- Go 加密 → Java 解密
- Java 摘要 → Go 匹配

参考命令：

```bash
java -classpath jasypt-1.9.3/lib/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.AlgorithmRegistryCLI

java -classpath jasypt-1.9.3/lib/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI \
  input="Hello World" password="mypassword" algorithm="PBEWithMD5AndDES"

java -classpath jasypt-1.9.3/lib/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI \
  input="..." password="mypassword" algorithm="PBEWithMD5AndDES"

java -classpath jasypt-1.9.3/lib/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.JasyptStringDigestCLI \
  input="Hello World" algorithm="SHA-256"
```

## 说明

- 该项目优先保证与 Java jasypt 的结果兼容，而不是重新设计新的 Go 风格 API。
- 某些算法的兼容实现依赖 Java/SunJCE 的实际行为，例如 `PBEWithMD5AndTripleDES` 的派生逻辑。
- 包结构已经做了初步细分；如果后续继续演进，可以再将 KDF、算法注册、底层 cipher 进一步拆分。
