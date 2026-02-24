import boto3
from typing import Union
from cryptography.hazmat.primitives.asymmetric import rsa, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.padding import AsymmetricPadding, PKCS1v15
from cryptography.hazmat.primitives.serialization import load_der_public_key


class KMSPrivateKey(rsa.RSAPrivateKey):
    def __init__(self, kms_client, key_id: str):
        self._kms = kms_client
        self._key_id = key_id

    def sign(
            self, 
            data: bytes,
            padding: AsymmetricPadding,
            algorithm: Union[utils.Prehashed, hashes.HashAlgorithm]
    ) -> bytes:
        if not isinstance(algorithm, utils.Prehashed):
            hasher = hashes.Hash(algorithm)
            hasher.update(data)
            digest = hasher.finalize()
            hash_alg = algorithm
        else:
            digest = data
            hash_alg = algorithm._algorithm
        
        kms_algorithm = self._map_to_kms_algorithm(padding, hash_alg)

        response = self._kms.sign(
            KeyId = self._key_id,
            Message = digest,
            SigningAlgorithm = kms_algorithm,
            MessageType = "DIGEST"
        )

        return response["Signature"]
    
    def decrypt(self, ciphertext: bytes, padding: AsymmetricPadding) -> bytes:
        raise NotImplementedError()
    
    def _map_to_kms_algorithm(
            self,
            padding: AsymmetricPadding,
            algorithm: hashes.HashAlgorithm
    ) -> bytes:
        if isinstance(padding, PKCS1v15) and isinstance(algorithm, hashes.SHA256):
            return "RSASSA_PKCS1_V1_5_SHA_256"
        else:
            raise NotImplementedError()
        
    @property
    def key_size(self) -> int:
        key_spec = self._kms.describe_key(KeyId='alias/web_ca_key')["KeyMetadata"]['KeySpec'].split('_')[1]
        
        return int(key_spec.split('_')[1])
    
    def public_key(self) -> rsa.RSAPublicKey:
        response = self._kms.get_public_key(KeyId=self._key_id)

        der_data = response["PublicKey"]
        pub = load_der_public_key(der_data)

        if not isinstance(pub, rsa.RSAPublicKey):
            raise TypeError("KMS public key is not RSA")
        
        return pub
    
    def private_numbers(self) -> rsa.RSAPrivateNumbers:
        raise NotImplementedError()
    
    def private_bytes(
            self, 
            encoding: serialization.Encoding, 
            format: serialization.PrivateFormat, 
            encryption_algorithm: serialization.KeySerializationEncryption
    ) -> bytes:
        raise NotImplementedError()
    
    def __copy__(self) -> "KMSPrivateKey":
        return self
    
    def __deecopy__(self, memo:dict) -> "KMSPrivateKey":
        return self
    
