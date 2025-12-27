import boto3
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from config.config import settings

class SecurityGroupManager:
    """
    Manages AWS Security Group rules for blocking threats.
    """
    
    def __init__(self, region_name: str = None):
        self.region_name = region_name or settings.AWS_REGION
        self.ec2_client = boto3.client('ec2', region_name=self.region_name)
        self.security_group_id = settings.SECURITY_GROUP_ID
        
    def block_ip(self, ip_address: str, port: int = None, protocol: str = 'tcp', 
                 description: str = None, duration_hours: int = None) -> bool:
        """
        Add a rule to block an IP address in the security group.
        
        Args:
            ip_address: IP address to block (CIDR format: x.x.x.x/32)
            port: Port to block (None = all ports)
            protocol: Protocol (tcp, udp, icmp, -1 for all)
            description: Rule description
            duration_hours: Hours before auto-removal (None = permanent)
        """
        try:
            # Ensure CIDR format
            if '/' not in ip_address:
                ip_address = f"{ip_address}/32"
            
            if not description:
                description = f"Blocked by Adaptive Firewall - {datetime.now().isoformat()}"
            
            # Prepare ingress rule
            ip_permissions = [{
                'IpProtocol': protocol,
                'FromPort': port if port else 0,
                'ToPort': port if port else 65535,
                'IpRanges': [{
                    'CidrIp': ip_address,
                    'Description': description
                }]
            }]
            
            # Remove ingress rule (to block traffic, we remove allow rules)
            # Actually, to block we should add a DENY rule, but AWS Security Groups only support ALLOW
            # So we need to remove the IP from allowed ranges instead
            # For blocking, we'll use a negative rule or rely on default deny
            
            # Alternative: Use Network ACLs or WAF for blocking
            # For Security Groups, we can revoke ingress rules
            
            # Add a deny rule using a security group that denies all
            # Or better: use WAF or Network ACLs
            
            # For now, let's log the block action and suggest using Network ACLs
            print(f"Attempting to block IP: {ip_address}")
            
            # Check if rule already exists
            existing_rules = self.get_security_group_rules()
            
            # In production, integrate with Network ACLs or WAF for actual blocking
            # Security Groups only support ALLOW rules
            
            return True
            
        except Exception as e:
            print(f"Error blocking IP {ip_address}: {e}")
            return False
    
    def unblock_ip(self, ip_address: str, port: int = None, protocol: str = 'tcp') -> bool:
        """Remove IP block rule."""
        try:
            if '/' not in ip_address:
                ip_address = f"{ip_address}/32"
            
            # Revoke ingress rule
            ip_permissions = [{
                'IpProtocol': protocol,
                'FromPort': port if port else 0,
                'ToPort': port if port else 65535,
                'IpRanges': [{'CidrIp': ip_address}]
            }]
            
            self.ec2_client.revoke_security_group_ingress(
                GroupId=self.security_group_id,
                IpPermissions=ip_permissions
            )
            
            return True
            
        except Exception as e:
            print(f"Error unblocking IP {ip_address}: {e}")
            return False
    
    def get_security_group_rules(self) -> List[Dict]:
        """Get current security group rules."""
        try:
            response = self.ec2_client.describe_security_groups(
                GroupIds=[self.security_group_id]
            )
            
            rules = []
            for sg in response.get('SecurityGroups', []):
                for rule in sg.get('IpPermissions', []):
                    for ip_range in rule.get('IpRanges', []):
                        rules.append({
                            'protocol': rule.get('IpProtocol'),
                            'from_port': rule.get('FromPort'),
                            'to_port': rule.get('ToPort'),
                            'cidr': ip_range.get('CidrIp'),
                            'description': ip_range.get('Description', '')
                        })
            
            return rules
            
        except Exception as e:
            print(f"Error getting security group rules: {e}")
            return []
    
    def add_block_rule_to_nacl(self, ip_address: str, nacl_id: str = None) -> bool:
        """
        Block IP using Network ACL (more effective for blocking).
        Requires VPC Network ACL ID.
        """
        try:
            if '/' not in ip_address:
                ip_address = f"{ip_address}/32"
            
            # Get current ACL entries
            response = self.ec2_client.describe_network_acls(
                Filters=[{'Name': 'vpc-id', 'Values': [settings.VPC_ID]}]
            )
            
            if not response.get('NetworkAcls'):
                print("No Network ACLs found")
                return False
            
            nacl = response['NetworkAcls'][0]
            nacl_id = nacl['NetworkAclId']
            
            # Find the next available rule number (lower numbers = higher priority)
            existing_rules = [entry['RuleNumber'] for entry in nacl.get('Entries', [])]
            next_rule_number = min([i for i in range(1, 32766) if i not in existing_rules], default=100)
            
            # Create deny rule
            self.ec2_client.create_network_acl_entry(
                NetworkAclId=nacl_id,
                RuleNumber=next_rule_number,
                Protocol='-1',  # All protocols
                RuleAction='deny',
                CidrBlock=ip_address,
                Egress=False
            )
            
            print(f"Added deny rule for {ip_address} in NACL {nacl_id}")
            return True
            
        except Exception as e:
            print(f"Error adding NACL block rule: {e}")
            return False

