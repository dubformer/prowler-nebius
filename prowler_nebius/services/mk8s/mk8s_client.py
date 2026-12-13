from prowler.providers.common.provider import Provider

from prowler_nebius.services.mk8s.mk8s_service import MK8S

mk8s_client = MK8S(Provider.get_global_provider())
