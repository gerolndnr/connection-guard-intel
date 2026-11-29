"""Open-proxy evidence from PaperStream's signed offline feed."""

import base64
import datetime
import gzip
import io
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import maxminddb

from .model import PROXY, net


SOURCE_ID = 'proxy-paperstream'
URL = 'https://intel.paperstream.dev/feed/intel-lite.mmdb.gz'
# The public feed key from ProxyShield's IntelDatabase, also used by its offline client.
PUBLIC_KEY = base64.b64decode('+VaJhOVqyD/USYygb/isK/EQVa8UJ/RmLHcmSMXWSO8=')
TERMS = 'PaperStream Intel public open-proxy data; upstream includes monosans/proxy-list (MIT); paperstream.dev/api'
MAX_AGE = datetime.timedelta(hours=72)
MAX_DOWNLOAD = 16 * 1024 * 1024
MAX_DATABASE = 64 * 1024 * 1024
MAX_PROXIES = 50_000
# The database can coalesce adjacent addresses with identical flags. Do not import large proxy ranges.
MAX_ADDRESSES_PER_RECORD = 16


def read_open_proxies(packed, signature, now):
    """Authenticate the compressed file and extract only fresh public open-proxy evidence."""
    if not packed or len(packed) > MAX_DOWNLOAD:
        raise ValueError('PaperStream compressed database exceeds its bound')
    Ed25519PublicKey.from_public_bytes(PUBLIC_KEY).verify(base64.b64decode(signature.strip(), validate=True), packed)
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as zipped:
        data = zipped.read(MAX_DATABASE + 1)
    if len(data) > MAX_DATABASE:
        raise ValueError('PaperStream database exceeds its decompressed bound')

    with tempfile.NamedTemporaryFile() as database:
        database.write(data)
        database.flush()
        with maxminddb.open_database(database.name) as reader:
            metadata = reader.metadata()
            as_of = datetime.datetime.fromtimestamp(metadata.build_epoch, datetime.timezone.utc)
            if metadata.database_type != 'PaperStream-Intel' or not now - MAX_AGE <= as_of <= now:
                raise ValueError('PaperStream database has an unexpected type or age')
            addresses = set()
            for network, record in reader:
                if network.num_addresses > MAX_ADDRESSES_PER_RECORD or not isinstance(record, dict):
                    continue
                reasons = record.get('reasons')
                if record.get('proxy') is not True or not isinstance(reasons, list) or 'open-proxy' not in reasons:
                    continue
                for address in network:
                    host = net(str(address))
                    if host is not None:
                        addresses.add(host)
                if len(addresses) > MAX_PROXIES:
                    raise ValueError('PaperStream open-proxy count exceeds its bound')
            if not addresses:
                raise ValueError('PaperStream database has no usable open-proxy records')
    return addresses, as_of


def collect(now, fetch):
    report = dict(id=SOURCE_ID, category=PROXY, url=URL, terms=TERMS, optional=True)
    try:
        packed = fetch(URL, timeout=45, limit=MAX_DOWNLOAD)
        signature = fetch(URL + '.sig', timeout=15, limit=128)
        addresses, as_of = read_open_proxies(packed, signature, now)
    except Exception as error:  # An optional feed failure must not prevent the regular lists from publishing.
        report.update(status='failed', entries=0, error=f'{type(error).__name__}: {str(error)[:160]}')
        return set(), report
    report.update(status='ok', entries=len(addresses), data_as_of=as_of.strftime('%Y-%m-%dT%H:%M:%SZ'), error=None)
    return addresses, report
