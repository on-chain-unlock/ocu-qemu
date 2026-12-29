"""Install only the known lab image from a local release ZIP or CPIO."""
from pathlib import Path
import hashlib,sys,zipfile,os
root=Path(__file__).resolve().parents[1]
expected='dfcd7e8e64c193b3e0621acf0fafb274040b7f1071d8a9d8be085ceb1886a037'
target=root/'images/factory.cpio.gz'
if len(sys.argv)>2:sys.exit('usage: python3 tools/image.py [RELEASE_ZIP_OR_FACTORY]')
source=Path(sys.argv[1]) if len(sys.argv)==2 else target
if not source.is_file():sys.exit('Missing factory. See README.md for release installation.')
if zipfile.is_zipfile(source):
    with zipfile.ZipFile(source) as z:
        item=z.getinfo('OCU-Kit/images/factory.cpio.gz')
        if item.file_size>16000000:sys.exit('Unexpected image size')
        data=z.read(item)
else:
    data=source.read_bytes()
if hashlib.sha256(data).hexdigest()!=expected:sys.exit('Factory digest mismatch')
if source!=target:
    os.umask(0o077)
    target.parent.mkdir(exist_ok=True)
    if target.parent.is_symlink() or target.is_symlink():sys.exit('Refusing symbolic link')
    if target.exists():
        if target.read_bytes()!=data:sys.exit('Different factory already installed')
    else:
        with target.open('xb') as f:f.write(data)
print('Verified OCU factory SHA-256',expected)
