#!/usr/bin/env python3
"""
CryptoForge - 综合加密解密命令行工具
支持对称加密（AES、ChaCha20）和非对称加密（RSA、ECC）

使用GNU General Public License 3.0许可证开源
"""

import os
import sys
import json
import base64
import getpass
import argparse
from pathlib import Path
from typing import Union, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

# 加密库导入
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import hashes, hmac, padding, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding as asym_padding
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.backends import default_backend
    from cryptography.exceptions import InvalidSignature
except ImportError:
    print("错误: 需要安装 cryptography 库")
    print("请运行: pip install cryptography")
    sys.exit(1)

# ==================== 枚举和配置类 ====================

class EncryptionType(Enum):
    """加密类型"""
    SYMMETRIC = "symmetric"
    ASYMMETRIC = "asymmetric"

class SymmetricAlgorithm(Enum):
    """对称加密算法"""
    AES_256_GCM = "aes-256-gcm"
    AES_256_CBC = "aes-256-cbc"
    CHACHA20 = "chacha20"

class AsymmetricAlgorithm(Enum):
    """非对称加密算法"""
    RSA_2048 = "rsa-2048"
    RSA_4096 = "rsa-4096"
    ECC_P256 = "ecc-p256"
    ECC_P384 = "ecc-p384"
    ECC_P521 = "ecc-p521"

class Encoding(Enum):
    """输出编码格式"""
    BASE64 = "base64"
    HEX = "hex"
    RAW = "raw"

@dataclass
class EncryptedData:
    """加密数据结构"""
    algorithm: str
    ciphertext: bytes
    iv: Optional[bytes] = None
    tag: Optional[bytes] = None
    salt: Optional[bytes] = None
    encrypted_key: Optional[bytes] = None
    signature: Optional[bytes] = None

    def to_dict(self) -> dict:
        """转换为字典"""
        data = {
            "algorithm": self.algorithm,
            "ciphertext": base64.b64encode(self.ciphertext).decode('utf-8')
        }
        if self.iv:
            data["iv"] = base64.b64encode(self.iv).decode('utf-8')
        if self.tag:
            data["tag"] = base64.b64encode(self.tag).decode('utf-8')
        if self.salt:
            data["salt"] = base64.b64encode(self.salt).decode('utf-8')
        if self.encrypted_key:
            data["encrypted_key"] = base64.b64encode(self.encrypted_key).decode('utf-8')
        if self.signature:
            data["signature"] = base64.b64encode(self.signature).decode('utf-8')
        return data

    @classmethod
    def from_dict(cls, data: dict) -> 'EncryptedData':
        """从字典创建"""
        return cls(
            algorithm=data["algorithm"],
            ciphertext=base64.b64decode(data["ciphertext"]),
            iv=base64.b64decode(data["iv"]) if "iv" in data else None,
            tag=base64.b64decode(data["tag"]) if "tag" in data else None,
            salt=base64.b64decode(data["salt"]) if "salt" in data else None,
            encrypted_key=base64.b64decode(data["encrypted_key"]) if "encrypted_key" in data else None,
            signature=base64.b64decode(data["signature"]) if "signature" in data else None
        )

# ==================== 核心加密类 ====================

class CryptoForge:
    """CryptoForge 主类 - 处理所有加密解密操作"""
    
    def __init__(self, backend=None):
        self.backend = backend or default_backend()
        self.salt_size = 16
        self.iv_size = 16
        self.gcm_tag_size = 16
        self.pbkdf2_iterations = 100000
        
    # ========== 辅助方法 ==========
    
    def _generate_salt(self) -> bytes:
        """生成随机盐"""
        return os.urandom(self.salt_size)
    
    def _generate_iv(self) -> bytes:
        """生成随机IV"""
        return os.urandom(self.iv_size)
    
    def _derive_key(self, password: str, salt: bytes, key_length: int = 32) -> bytes:
        """使用PBKDF2从密码派生密钥"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            iterations=self.pbkdf2_iterations,
            backend=self.backend
        )
        return kdf.derive(password.encode('utf-8'))
    
    def _encode_output(self, data: bytes, encoding: Encoding) -> str:
        """编码输出数据"""
        if encoding == Encoding.BASE64:
            return base64.b64encode(data).decode('utf-8')
        elif encoding == Encoding.HEX:
            return data.hex()
        else:  # RAW
            return data.decode('utf-8', errors='ignore')
    
    def _decode_input(self, data: str, encoding: Encoding) -> bytes:
        """解码输入数据"""
        if encoding == Encoding.BASE64:
            return base64.b64decode(data)
        elif encoding == Encoding.HEX:
            return bytes.fromhex(data)
        else:  # RAW
            return data.encode('utf-8')
    
    # ========== 对称加密 ==========
    
    def encrypt_symmetric(self, data: Union[str, bytes], password: str, 
                          algorithm: SymmetricAlgorithm = SymmetricAlgorithm.AES_256_GCM,
                          encoding: Encoding = Encoding.BASE64) -> str:
        """对称加密"""
        # 准备数据
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        # 生成盐和IV
        salt = self._generate_salt()
        iv = self._generate_iv()
        
        # 从密码派生密钥
        key = self._derive_key(password, salt, 32)  # 256位密钥
        
        # 根据算法加密
        if algorithm == SymmetricAlgorithm.AES_256_GCM:
            ciphertext, tag = self._aes_gcm_encrypt(data, key, iv)
            encrypted = EncryptedData(
                algorithm=algorithm.value,
                ciphertext=ciphertext,
                iv=iv,
                tag=tag,
                salt=salt
            )
        elif algorithm == SymmetricAlgorithm.AES_256_CBC:
            ciphertext = self._aes_cbc_encrypt(data, key, iv)
            encrypted = EncryptedData(
                algorithm=algorithm.value,
                ciphertext=ciphertext,
                iv=iv,
                salt=salt
            )
        elif algorithm == SymmetricAlgorithm.CHACHA20:
            ciphertext = self._chacha20_encrypt(data, key, iv)
            encrypted = EncryptedData(
                algorithm=algorithm.value,
                ciphertext=ciphertext,
                iv=iv,
                salt=salt
            )
        else:
            raise ValueError(f"不支持的算法: {algorithm}")
        
        # 序列化并编码
        json_str = json.dumps(encrypted.to_dict())
        return self._encode_output(json_str.encode('utf-8'), encoding)
    
    def decrypt_symmetric(self, encrypted_data: str, password: str,
                          encoding: Encoding = Encoding.BASE64) -> bytes:
        """对称解密"""
        # 解码并反序列化
        json_bytes = self._decode_input(encrypted_data, encoding)
        data_dict = json.loads(json_bytes.decode('utf-8'))
        encrypted = EncryptedData.from_dict(data_dict)
        
        # 从密码派生密钥
        key = self._derive_key(password, encrypted.salt, 32)
        
        # 根据算法解密
        algorithm = SymmetricAlgorithm(encrypted.algorithm)
        
        if algorithm == SymmetricAlgorithm.AES_256_GCM:
            if not encrypted.tag:
                raise ValueError("GCM模式需要tag")
            plaintext = self._aes_gcm_decrypt(encrypted.ciphertext, key, 
                                             encrypted.iv, encrypted.tag)
        elif algorithm == SymmetricAlgorithm.AES_256_CBC:
            plaintext = self._aes_cbc_decrypt(encrypted.ciphertext, key, encrypted.iv)
        elif algorithm == SymmetricAlgorithm.CHACHA20:
            plaintext = self._chacha20_decrypt(encrypted.ciphertext, key, encrypted.iv)
        else:
            raise ValueError(f"不支持的算法: {encrypted.algorithm}")
        
        return plaintext
    
    def _aes_gcm_encrypt(self, data: bytes, key: bytes, iv: bytes) -> Tuple[bytes, bytes]:
        """AES-GCM加密"""
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        return ciphertext, encryptor.tag
    
    def _aes_gcm_decrypt(self, ciphertext: bytes, key: bytes, iv: bytes, tag: bytes) -> bytes:
        """AES-GCM解密"""
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=self.backend)
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    
    def _aes_cbc_encrypt(self, data: bytes, key: bytes, iv: bytes) -> bytes:
        """AES-CBC加密"""
        # 填充数据
        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(data) + padder.finalize()
        
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        return encryptor.update(padded_data) + encryptor.finalize()
    
    def _aes_cbc_decrypt(self, ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        """AES-CBC解密"""
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=self.backend)
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        # 去除填充
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        return unpadder.update(padded_data) + unpadder.finalize()
    
    def _chacha20_encrypt(self, data: bytes, key: bytes, iv: bytes) -> bytes:
        """ChaCha20加密"""
        algorithm = algorithms.ChaCha20(key, iv[:16])  # ChaCha20使用16字节nonce
        cipher = Cipher(algorithm, mode=None, backend=self.backend)
        encryptor = cipher.encryptor()
        return encryptor.update(data) + encryptor.finalize()
    
    def _chacha20_decrypt(self, ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        """ChaCha20解密"""
        algorithm = algorithms.ChaCha20(key, iv[:16])
        cipher = Cipher(algorithm, mode=None, backend=self.backend)
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    
    # ========== 非对称加密 ==========
    
    def generate_keypair(self, algorithm: AsymmetricAlgorithm, 
                         private_key_path: str = None, 
                         public_key_path: str = None,
                         password: str = None) -> Tuple[bytes, bytes]:
        """生成密钥对"""
        if algorithm == AsymmetricAlgorithm.RSA_2048:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=self.backend
            )
        elif algorithm == AsymmetricAlgorithm.RSA_4096:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=4096,
                backend=self.backend
            )
        elif algorithm == AsymmetricAlgorithm.ECC_P256:
            private_key = ec.generate_private_key(
                ec.SECP256R1(),
                backend=self.backend
            )
        elif algorithm == AsymmetricAlgorithm.ECC_P384:
            private_key = ec.generate_private_key(
                ec.SECP384R1(),
                backend=self.backend
            )
        elif algorithm == AsymmetricAlgorithm.ECC_P521:
            private_key = ec.generate_private_key(
                ec.SECP521R1(),
                backend=self.backend
            )
        else:
            raise ValueError(f"不支持的算法: {algorithm}")
        
        public_key = private_key.public_key()
        
        # 序列化私钥
        if password:
            # 加密私钥
            encryption_algorithm = serialization.BestAvailableEncryption(
                password.encode('utf-8')
            )
        else:
            encryption_algorithm = serialization.NoEncryption()
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )
        
        # 序列化公钥
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # 保存到文件
        if private_key_path:
            with open(private_key_path, 'wb') as f:
                f.write(private_pem)
        
        if public_key_path:
            with open(public_key_path, 'wb') as f:
                f.write(public_pem)
        
        return private_pem, public_pem
    
    def encrypt_asymmetric(self, data: Union[str, bytes], public_key_data: Union[str, bytes],
                          encoding: Encoding = Encoding.BASE64) -> str:
        """非对称加密（使用公钥）"""
        # 准备数据
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        # 加载公钥
        if isinstance(public_key_data, str):
            if public_key_data.startswith('-----BEGIN'):
                public_key = serialization.load_pem_public_key(
                    public_key_data.encode('utf-8'),
                    backend=self.backend
                )
            else:
                with open(public_key_data, 'rb') as f:
                    public_key = serialization.load_pem_public_key(
                        f.read(),
                        backend=self.backend
                    )
        else:
            public_key = serialization.load_pem_public_key(
                public_key_data,
                backend=self.backend
            )
        
        # 确定算法类型
        if isinstance(public_key, rsa.RSAPublicKey):
            # RSA加密 - 使用混合加密（生成临时密钥加密数据，再用RSA加密临时密钥）
            return self._rsa_hybrid_encrypt(data, public_key, encoding)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            # ECC加密 - 使用ECIES
            return self._ecc_encrypt(data, public_key, encoding)
        else:
            raise ValueError("不支持的密钥类型")
    
    def decrypt_asymmetric(self, encrypted_data: str, private_key_data: Union[str, bytes],
                          password: str = None, encoding: Encoding = Encoding.BASE64) -> bytes:
        """非对称解密（使用私钥）"""
        # 加载私钥
        if isinstance(private_key_data, str):
            if private_key_data.startswith('-----BEGIN'):
                if password:
                    private_key = serialization.load_pem_private_key(
                        private_key_data.encode('utf-8'),
                        password=password.encode('utf-8'),
                        backend=self.backend
                    )
                else:
                    private_key = serialization.load_pem_private_key(
                        private_key_data.encode('utf-8'),
                        password=None,
                        backend=self.backend
                    )
            else:
                with open(private_key_data, 'rb') as f:
                    if password:
                        private_key = serialization.load_pem_private_key(
                            f.read(),
                            password=password.encode('utf-8'),
                            backend=self.backend
                        )
                    else:
                        private_key = serialization.load_pem_private_key(
                            f.read(),
                            password=None,
                            backend=self.backend
                        )
        else:
            if password:
                private_key = serialization.load_pem_private_key(
                    private_key_data,
                    password=password.encode('utf-8'),
                    backend=self.backend
                )
            else:
                private_key = serialization.load_pem_private_key(
                    private_key_data,
                    password=None,
                    backend=self.backend
                )
        
        # 解码加密数据
        json_bytes = self._decode_input(encrypted_data, encoding)
        data_dict = json.loads(json_bytes.decode('utf-8'))
        encrypted = EncryptedData.from_dict(data_dict)
        
        # 根据算法解密
        if encrypted.algorithm.startswith('rsa'):
            return self._rsa_hybrid_decrypt(encrypted, private_key)
        elif encrypted.algorithm.startswith('ecc'):
            return self._ecc_decrypt(encrypted, private_key)
        else:
            raise ValueError(f"不支持的算法: {encrypted.algorithm}")
    
    def _rsa_hybrid_encrypt(self, data: bytes, public_key: rsa.RSAPublicKey,
                           encoding: Encoding) -> str:
        """RSA混合加密"""
        # 生成临时AES密钥
        aes_key = os.urandom(32)  # 256位
        iv = self._generate_iv()
        
        # 使用AES-GCM加密数据
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        tag = encryptor.tag
        
        # 使用RSA加密AES密钥
        encrypted_key = public_key.encrypt(
            aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        encrypted = EncryptedData(
            algorithm="rsa-hybrid",
            ciphertext=ciphertext,
            iv=iv,
            tag=tag,
            encrypted_key=encrypted_key
        )
        
        json_str = json.dumps(encrypted.to_dict())
        return self._encode_output(json_str.encode('utf-8'), encoding)
    
    def _rsa_hybrid_decrypt(self, encrypted: EncryptedData, private_key) -> bytes:
        """RSA混合解密"""
        # 解密AES密钥
        aes_key = private_key.decrypt(
            encrypted.encrypted_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        # 使用AES-GCM解密数据
        cipher = Cipher(
            algorithms.AES(aes_key),
            modes.GCM(encrypted.iv, encrypted.tag),
            backend=self.backend
        )
        decryptor = cipher.decryptor()
        return decryptor.update(encrypted.ciphertext) + decryptor.finalize()
    
    def _ecc_encrypt(self, data: bytes, public_key: ec.EllipticCurvePublicKey,
                    encoding: Encoding) -> str:
        """ECC加密（简化版ECIES）"""
        # 生成临时ECC密钥对
        ephemeral_private = ec.generate_private_key(
            public_key.curve,
            backend=self.backend
        )
        ephemeral_public = ephemeral_private.public_key()
        
        # 执行ECDH生成共享密钥
        shared_key = ephemeral_private.exchange(ec.ECDH(), public_key)
        
        # 使用HKDF派生AES密钥
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'ecc-encryption',
            backend=self.backend
        ).derive(shared_key)
        
        # 使用AES-GCM加密数据
        iv = self._generate_iv()
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        tag = encryptor.tag
        
        # 序列化临时公钥
        ephemeral_public_bytes = ephemeral_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        encrypted = EncryptedData(
            algorithm="ecc-ecies",
            ciphertext=ciphertext,
            iv=iv,
            tag=tag,
            encrypted_key=ephemeral_public_bytes  # 这里存储临时公钥而不是加密的密钥
        )
        
        json_str = json.dumps(encrypted.to_dict())
        return self._encode_output(json_str.encode('utf-8'), encoding)
    
    def _ecc_decrypt(self, encrypted: EncryptedData, private_key) -> bytes:
        """ECC解密"""
        # 加载临时公钥
        ephemeral_public = serialization.load_pem_public_key(
            encrypted.encrypted_key,
   