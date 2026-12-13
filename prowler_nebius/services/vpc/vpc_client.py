from prowler.providers.common.provider import Provider

from prowler_nebius.services.compute.compute_client import compute_client
from prowler_nebius.services.vpc.vpc_service import VPC

vpc_client = VPC(Provider.get_global_provider())
vpc_client.link_instances(compute_client.instances)
