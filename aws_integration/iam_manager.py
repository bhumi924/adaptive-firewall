import boto3
from typing import List, Dict
from config.config import settings

class IAMManager:
    """
    Manages IAM roles and policies for the adaptive firewall system.
    """
    
    def __init__(self, region_name: str = None):
        self.region_name = region_name or settings.AWS_REGION
        self.iam_client = boto3.client('iam', region_name=self.region_name)
    
    def get_required_permissions(self) -> List[str]:
        """
        Returns list of required IAM permissions for the adaptive firewall.
        """
        return [
            'ec2:DescribeSecurityGroups',
            'ec2:AuthorizeSecurityGroupIngress',
            'ec2:RevokeSecurityGroupIngress',
            'ec2:DescribeNetworkAcls',
            'ec2:CreateNetworkAclEntry',
            'ec2:DeleteNetworkAclEntry',
            'logs:CreateLogGroup',
            'logs:CreateLogStream',
            'logs:PutLogEvents',
            'logs:DescribeLogStreams',
            'logs:GetLogEvents',
            'cloudwatch:PutMetricData',
            'cloudwatch:GetMetricStatistics'
        ]
    
    def create_firewall_policy(self, policy_name: str = 'AdaptiveFirewallPolicy') -> str:
        """
        Create an IAM policy with required permissions.
        Returns policy ARN.
        """
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "ec2:DescribeSecurityGroups",
                        "ec2:AuthorizeSecurityGroupIngress",
                        "ec2:RevokeSecurityGroupIngress",
                        "ec2:DescribeNetworkAcls",
                        "ec2:CreateNetworkAclEntry",
                        "ec2:DeleteNetworkAclEntry"
                    ],
                    "Resource": "*"
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "logs:CreateLogGroup",
                        "logs:CreateLogStream",
                        "logs:PutLogEvents",
                        "logs:DescribeLogStreams",
                        "logs:GetLogEvents"
                    ],
                    "Resource": "*"
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "cloudwatch:PutMetricData",
                        "cloudwatch:GetMetricStatistics"
                    ],
                    "Resource": "*"
                }
            ]
        }
        
        import json
        try:
            response = self.iam_client.create_policy(
                PolicyName=policy_name,
                PolicyDocument=json.dumps(policy_document)
            )
            return response['Policy']['Arn']
        except Exception as e:
            print(f"Error creating policy: {e}")
            return None

