"""
PyInstaller hook for Streamlit
This hook ensures all Streamlit dependencies and data files are included in the bundle.
"""

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules, copy_metadata

# Collect all Streamlit components
datas, binaries, hiddenimports = collect_all('streamlit')

# Add Streamlit metadata (required for version detection)
datas += copy_metadata('streamlit')

# Collect additional package data and metadata
packages_to_collect = [
    'altair',
    'pandas',
    'numpy',
    'pyarrow',
    'pydeck',
    'tornado',
    'PIL',
    'presidio_analyzer',
    'presidio_anonymizer',
    'faker',
    'spacy',
    'thinc',
    'cymem',
    'preshed',
    'murmurhash',
    'blis',
    'srsly',
    'wasabi',
    'catalogue',
    'pydantic',
    'pydantic_core',
    'cryptography',
    'openpyxl',
    'jsonschema',
    'toml',
    'click',
    'packaging',
    'requests',
    'urllib3',
    'certifi',
    'charset_normalizer',
    'idna',
    'en_core_web_lg',  # spaCy language model - CRITICAL for PII detection
]

for package in packages_to_collect:
    try:
        pkg_datas, pkg_binaries, pkg_hiddenimports = collect_all(package)
        datas += pkg_datas
        binaries += pkg_binaries
        hiddenimports += pkg_hiddenimports
    except Exception:
        pass

# Collect metadata for packages that need it
metadata_packages = [
    'streamlit',
    'altair',
    'pandas',
    'numpy',
    'pydeck',
    'presidio_analyzer',
    'presidio_anonymizer',
    'faker',
    'spacy',
    'pydantic',
    'importlib_metadata',
    'packaging',
    'en_core_web_lg',  # spaCy model metadata
]

for pkg in metadata_packages:
    try:
        datas += copy_metadata(pkg)
    except Exception:
        pass

# Additional hidden imports for Streamlit and dependencies
hiddenimports += [
    'streamlit',
    'streamlit.web',
    'streamlit.web.cli',
    'streamlit.web.server',
    'streamlit.web.server.server',
    'streamlit.runtime',
    'streamlit.runtime.scriptrunner',
    'streamlit.runtime.caching',
    'streamlit.runtime.state',
    'streamlit.components',
    'streamlit.components.v1',
    'streamlit.elements',
    'streamlit.delta_generator',
    'streamlit.config',
    'streamlit.file_util',
    'streamlit.logger',
    'streamlit.proto',

    # Tornado (Streamlit's web server)
    'tornado',
    'tornado.web',
    'tornado.websocket',
    'tornado.httpserver',
    'tornado.ioloop',
    'tornado.netutil',
    'tornado.platform',
    'tornado.platform.asyncio',

    # Pandas and data handling
    'pandas',
    'pandas.io.formats.style',
    'pandas._libs.tslibs.timedeltas',
    'pandas._libs.tslibs.nattype',
    'pandas._libs.tslibs.np_datetime',
    'pandas.core.arrays.masked',

    # NumPy
    'numpy',
    'numpy.core',
    'numpy.core._methods',
    'numpy.lib.format',

    # PyArrow (for dataframes)
    'pyarrow',
    'pyarrow.pandas_compat',
    'pyarrow.lib',

    # Altair (for charts)
    'altair',
    'altair.vegalite',
    'altair.vegalite.v5',

    # Pydeck (for maps)
    'pydeck',

    # Presidio (PII detection)
    'presidio_analyzer',
    'presidio_analyzer.nlp_engine',
    'presidio_analyzer.predefined_recognizers',
    'presidio_anonymizer',
    'presidio_anonymizer.operators',

    # Faker
    'faker',
    'faker.providers',

    # spaCy and NLP
    'spacy',
    'spacy.lang',
    'spacy.lang.en',
    'spacy.pipeline',
    'spacy.tokenizer',
    'thinc',
    'thinc.api',
    'thinc.backends',
    'thinc.backends.numpy_ops',
    'thinc.backends.ops',
    'thinc.layers',
    'cymem',
    'preshed',
    'murmurhash',
    'blis',
    'srsly',
    'wasabi',
    'catalogue',
    'en_core_web_lg',  # spaCy English model - MUST be included

    # Pydantic
    'pydantic',
    'pydantic.fields',
    'pydantic_core',

    # Cryptography
    'cryptography',
    'cryptography.fernet',
    'cryptography.hazmat',
    'cryptography.hazmat.primitives',
    'cryptography.hazmat.primitives.kdf',
    'cryptography.hazmat.primitives.kdf.pbkdf2',
    'cryptography.hazmat.primitives.hashes',
    'cryptography.hazmat.backends',

    # Excel support
    'openpyxl',
    'openpyxl.workbook',
    'openpyxl.worksheet',

    # Other dependencies
    'PIL',
    'PIL.Image',
    'jsonschema',
    'toml',
    'click',
    'packaging',
    'packaging.version',
    'packaging.specifiers',
    'requests',
    'urllib3',
    'certifi',
    'charset_normalizer',
    'idna',
    'email_validator',
    'validators',
    'watchdog',
    'watchdog.observers',
    'watchdog.events',
    'cachetools',
    'tenacity',
    'gitpython',
    'protobuf',
    'google.protobuf',
    'typing_extensions',
]

# Collect data files for Streamlit's static assets
try:
    datas += collect_data_files('streamlit', include_py_files=True)
except Exception:
    pass
