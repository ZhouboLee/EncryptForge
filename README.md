# CryptoForge 🔐

[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg)](https://www.python.org/downloads/)
[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://opensource.org/licenses/MIT)

CryptoForge 是一个功能强大的加密解密命令行工具，支持主流的对称加密和非对称加密算法。它提供了简单易用的命令行接口，让您可以轻松地加密文件、消息，生成密钥对，以及进行数字签名。

## ✨ 特性

- 🔑 **对称加密**：AES-256-GCM、AES-256-CBC、ChaCha20
- 🔐 **非对称加密**：RSA-2048、RSA-4096、ECC P-256/P-384/P-521
- 📝 **数字签名**：支持RSA-PSS和ECDSA签名
- 🔄 **混合加密**：RSA + AES混合加密方案
- 📂 **文件支持**：可以直接加密文件内容
- 🎨 **多种输出格式**：Base64、Hex、原始格式
- 🔒 **密钥保护**：支持密码加密的私钥
- 🚀 **简单易用**：直观的命令行接口

## 📦 安装

### 使用pip安装

```bash
# 克隆仓库
git clone https://github.com/yourusername/crypto-forge.git
cd crypto-forge

# 安装依赖
pip install cryptography

# 或者直接下载crypto_forge.py文件
```

### 设置别名（可选）

在 `.bashrc` 或 `.zshrc` 中添加：

```bash
alias crypto-forge='python /path/to/crypto_forge.py'
```

## 🚀 快速开始

### 对称加密

```bash
# 加密消息
crypto-forge encrypt "Hello, World!" -p "my-password" -o encrypted.txt

# 解密消息
crypto-forge decrypt encrypted.txt -p "my-password"
```

### 文件加密

```bash
# 加密文件（使用@前缀）
crypto-forge encrypt @secret.txt -p "password" -o secret.enc

# 解密文件
crypto-forge decrypt secret.enc -p "password" -o secret.txt
```

### 非对称加密

```bash
# 生成RSA密钥对
crypto-forge genkey rsa-2048 -priv private.pem -pub public.pem

# 使用公钥加密
crypto-forge encrypt-asym "Secret message" public.pem -o encrypted.txt

# 使用私钥解密
crypto-forge decrypt-asym encrypted.txt private.pem
```

### 数字签名

```bash
# 签名文件
crypto-forge sign document.txt private.pem -o signature.txt

# 验证签名
crypto-forge verify document.txt signature.txt public.pem
```

## 📖 详细使用指南

### 全局选项

| 选项 | 说明 |
|------|------|
| `-h, --help` | 显示帮助信息 |
| `command` | 要执行的命令 |

### 命令列表

#### 1. 对称加密 (`encrypt`)

```bash
crypto-forge encrypt [选项] <数据>
```

**选项：**
- `-p, --password`：加密密码（如果不提供，将提示输入）
- `-a, --algorithm`：加密算法（默认：aes-256-gcm）
  - `aes-256-gcm`：AES-256-GCM模式（推荐）
  - `aes-256-cbc`：AES-256-CBC模式
  - `chacha20`：ChaCha20流密码
- `-e, --encoding`：输出编码（默认：base64）
  - `base64`：Base64编码
  - `hex`：十六进制编码
  - `raw`：原始格式
- `-o, --output`：输出文件

**示例：**
```bash
# 使用不同算法
crypto-forge encrypt "数据" -p "密码" -a aes-256-cbc -o out.txt
crypto-forge encrypt "数据" -p "密码" -a chacha20 -o out.txt

# 十六进制输出
crypto-forge encrypt "数据" -p "密码" -e hex
```

#### 2. 对称解密 (`decrypt`)

```bash
crypto-forge decrypt [选项] <加密数据>
```

**选项：**
- `-p, --password`：解密密码
- `-e, --encoding`：输入编码
- `-o, --output`：输出文件

#### 3. 生成密钥对 (`genkey`)

```bash
crypto-forge genkey <算法> -priv <私钥文件> -pub <公钥文件> [选项]
```

**算法选项：**
- `rsa-2048`：RSA 2048位
- `rsa-4096`：RSA 4096位（更安全）
- `ecc-p256`：ECC P-256
- `ecc-p384`：ECC P-384
- `ecc-p521`：ECC P-521

**选项：**
- `-p, --password`：加密私钥的密码（可选）

**示例：**
```bash
# 生成加密的私钥
crypto-forge genkey rsa-4096 -priv private.pem -pub public.pem -p "key-password"
```

#### 4. 非对称加密 (`encrypt-asym`)

```bash
crypto-forge encrypt-asym <数据> <公钥文件> [选项]
```

**选项：**
- `-e, --encoding`：输出编码
- `-o, --output`：输出文件

#### 5. 非对称解密 (`decrypt-asym`)

```bash
crypto-forge decrypt-asym <加密数据> <私钥文件> [选项]
```

**选项：**
- `-p, --password`：私钥密码
- `-e, --encoding`：输入编码
- `-o, --output`：输出文件

#### 6. 签名 (`sign`)

```bash
crypto-forge sign <数据> <私钥文件> [选项]
```

**选项：**
- `-p, --password`：私钥密码
- `-e, --encoding`：签名编码
- `-o, --output`：输出文件

#### 7. 验证签名 (`verify`)

```bash
crypto-forge verify <原始数据> <签名> <公钥文件> [选项]
```

**选项：**
- `-e, --encoding`：签名编码

## 🔬 技术细节

### 加密算法详情

#### 对称加密
- **AES-256-GCM**：认证加密，提供机密性和完整性
- **AES-256-CBC**：使用PKCS7填充
- **ChaCha20**：流密码，高性能

#### 非对称加密
- **RSA**：OAEP填充，SHA-256哈希
- **ECC**：基于ECDH的ECIES方案

#### 密钥派生
- **PBKDF2**：100,000次迭代，SHA-256

### 数据格式

加密输出为JSON格式，包含：
- 算法标识
- 密文（Base64编码）
- IV/nonce
- 认证标签（GCM模式）
- 盐值（对称加密）
- 加密的密钥（混合加密）

## ⚠️ 安全注意事项

1. **密码强度**：使用强密码，避免常见词汇
2. **密钥保护**：妥善保管私钥，使用密码加密
3. **安全删除**：处理敏感文件后，考虑安全删除
4. **更新依赖**：定期更新cryptography库
5. **验证输出**：解密后验证数据完整性

## 🤝 贡献指南

欢迎贡献代码、报告问题或提出新功能建议！

1. Fork 项目
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 打开Pull Request

## 📄 版权声明与许可证

版权所有(C) 2026 Shattered_Starry_Sky，保留部分权利  
本项目采用 GPL-3.0 许可证 - 详见 [LICENSE](LICENSE) 文件

## 🙏 致谢

- [cryptography](https://cryptography.io/) - Python加密库
- 所有贡献者和用户

## 📞 联系方式

- 作者：[Shattered_Starry_Sky](https://github.com/ZhouboLee)
- 邮箱：[zhoubolee@163.com](zhoubolee@163.com)

---

**CryptoForge** - 锻造您的数字安全！🔨🔒