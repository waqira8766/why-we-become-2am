"""AES-256-GCM file envelope, with a new 96-bit nonce per encryption."""
import os, sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b'WWBSEAL1'
BUF = 2**20

def crypt(mode, source, target):
    key = bytes.fromhex(os.environ['WWB_BUNDLE_KEY'])
    if len(key) != 32: raise ValueError('Expected a 256-bit key')
    source, target = Path(source), Path(target)
    temp = target.with_name(target.name+'.tmp')
    try:
        with source.open('rb') as fi:
            if mode == 'seal':
                nonce = os.urandom(12); remaining = source.stat().st_size
                enc = Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor()
            elif mode == 'open':
                if fi.read(len(MAGIC)) != MAGIC: raise ValueError('Invalid envelope')
                nonce = fi.read(12); remaining = source.stat().st_size - len(MAGIC) - 12 - 16
                if remaining < 0: raise ValueError('Truncated envelope')
                fi.seek(-16,2); tag=fi.read(16); fi.seek(len(MAGIC)+12)
                enc=Cipher(algorithms.AES(key),modes.GCM(nonce,tag)).decryptor()
            else: raise ValueError('Unrecognized operation')
            enc.authenticate_additional_data(MAGIC)
            with temp.open('xb') as fo:
                if mode == 'seal': fo.write(MAGIC+nonce)
                while remaining:
                    data=fi.read(min(BUF,remaining))
                    if not data: raise ValueError('Truncated source')
                    remaining-=len(data); fo.write(enc.update(data))
                fo.write(enc.finalize())
                if mode == 'seal': fo.write(enc.tag)
        temp.replace(target)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise

if __name__=='__main__':
    if len(sys.argv)!=4: raise SystemExit('seal.py seal|open INPUT OUTPUT')
    crypt(*sys.argv[1:])
