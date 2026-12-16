from google.protobuf import descriptor_pb2
from google.protobuf import descriptor_pool
from google.protobuf import message_factory
from google.protobuf import duration_pb2


def build_response_class():

    descriptor = descriptor_pb2.FileDescriptorProto()

    descriptor.name = "secura_safe_browsing.proto"
    descriptor.package = "secura.safebrowsing"
    descriptor.syntax = "proto3"

    descriptor.dependency.append(
        "google/protobuf/duration.proto"
    )

    # Threat type enumeration

    threat_type = descriptor.enum_type.add()
    threat_type.name = "ThreatType"

    threat_types = {
        "THREAT_TYPE_UNSPECIFIED": 0,
        "MALWARE": 1,
        "SOCIAL_ENGINEERING": 2,
        "UNWANTED_SOFTWARE": 3,
        "POTENTIALLY_HARMFUL_APPLICATION": 4
    }

    for name, number in threat_types.items():

        value = threat_type.value.add()
        value.name = name
        value.number = number

    # Threat message

    threat = descriptor.message_type.add()
    threat.name = "Threat"

    url_field = threat.field.add()
    url_field.name = "url"
    url_field.number = 1
    url_field.label = 1
    url_field.type = 9

    types_field = threat.field.add()
    types_field.name = "threat_types"
    types_field.number = 2
    types_field.label = 3
    types_field.type = 14

    types_field.type_name = (
        ".secura.safebrowsing.ThreatType"
    )

    # SearchUrlsResponse message

    response = descriptor.message_type.add()
    response.name = "SearchUrlsResponse"

    threats_field = response.field.add()
    threats_field.name = "threats"
    threats_field.number = 1
    threats_field.label = 3
    threats_field.type = 11

    threats_field.type_name = (
        ".secura.safebrowsing.Threat"
    )

    cache_field = response.field.add()
    cache_field.name = "cache_duration"
    cache_field.number = 2
    cache_field.label = 1
    cache_field.type = 11

    cache_field.type_name = (
        ".google.protobuf.Duration"
    )

    pool = descriptor_pool.DescriptorPool()

    pool.AddSerializedFile(
        duration_pb2.DESCRIPTOR.serialized_pb
    )

    pool.Add(descriptor)

    message_descriptor = pool.FindMessageTypeByName(
        "secura.safebrowsing.SearchUrlsResponse"
    )

    return message_factory.GetMessageClass(
        message_descriptor
    )


SearchUrlsResponse = build_response_class()


THREAT_TYPE_NAMES = {
    0: "THREAT_TYPE_UNSPECIFIED",
    1: "MALWARE",
    2: "SOCIAL_ENGINEERING",
    3: "UNWANTED_SOFTWARE",
    4: "POTENTIALLY_HARMFUL_APPLICATION"
}


def decode_safe_browsing_response(content):

    if not isinstance(content, bytes):

        raise ValueError(
            "Expected binary response."
        )

    response = SearchUrlsResponse()

    response.ParseFromString(content)

    if not response.HasField("cache_duration"):

        raise ValueError(
            "Missing cache duration."
        )

    seconds = response.cache_duration.seconds
    nanos = response.cache_duration.nanos

    if seconds < 0 or not 0 <= nanos < 1_000_000_000:

        raise ValueError(
            "Invalid cache duration."
        )

    cache_duration = seconds + nanos / 1_000_000_000

    threats = []

    for threat in response.threats:

        if not threat.url or not threat.threat_types:

            raise ValueError(
                "Incomplete threat information."
            )

        threat_types = [
            THREAT_TYPE_NAMES.get(
                number,
                f"UNKNOWN_THREAT_TYPE_{number}"
            )

            for number in threat.threat_types
        ]

        threats.append({
            "url": threat.url,
            "threat_types": threat_types
        })

    return {
        "status": (
            "threat_detected"
            if threats
            else "no_match"
        ),
        "threats": threats,
        "cache_duration_seconds": cache_duration
    }