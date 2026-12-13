from prowler.providers.common.provider import Provider

from prowler_nebius.services.storage.storage_service import Storage

storage_client = Storage(Provider.get_global_provider())
