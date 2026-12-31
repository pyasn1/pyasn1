#
# This file is part of pyasn1 software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
# License: https://pyasn1.readthedocs.io/en/latest/license.html
#
import datetime
import pickle
import sys
from copy import deepcopy
import unittest

from tests.base import BaseTestCase

from pyasn1.type import useful


class FixedOffset(datetime.tzinfo):
    def __init__(self, offset, name):
        self.__offset = datetime.timedelta(minutes=offset)
        self.__name = name

    def utcoffset(self, dt):
        return self.__offset

    def tzname(self, dt):
        return self.__name

    def dst(self, dt):
        return datetime.timedelta(0)


UTC = FixedOffset(0, 'UTC')
UTC2 = FixedOffset(120, 'UTC')


class ObjectDescriptorTestCase(BaseTestCase):
    pass


class GeneralizedTimeTestCase(BaseTestCase):

    def testFromDateTime(self):
        assert useful.GeneralizedTime.fromDateTime(datetime.datetime(2017, 7, 11, 0, 1, 2, 3000, tzinfo=UTC)) == '20170711000102.003Z'

    def testFromDateTimeNoMicrosecond(self):
        assert useful.GeneralizedTime.fromDateTime(datetime.datetime(2017, 7, 11, 0, 1, 2, 0, tzinfo=UTC)) == '20170711000102Z'

    def testFromDateTimeFullMicrosecond(self):
        assert useful.GeneralizedTime.fromDateTime(datetime.datetime(2017, 7, 11, 0, 1, 2, 123456, tzinfo=UTC)) == '20170711000102.123456Z'

    def testToDateTime0(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2) == useful.GeneralizedTime('20170711000102').asDateTime

    def testToDateTime1(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=UTC) == useful.GeneralizedTime('20170711000102Z').asDateTime

    def testToDateTime2(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 300000, tzinfo=UTC) == useful.GeneralizedTime('20170711000102.3Z').asDateTime

    def testToDateTime3(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 300000, tzinfo=UTC) == useful.GeneralizedTime('20170711000102,3Z').asDateTime

    def testToDateTime4(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 300000, tzinfo=UTC) == useful.GeneralizedTime('20170711000102.3+0000').asDateTime

    def testToDateTime5(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 300000, tzinfo=UTC2) == useful.GeneralizedTime('20170711000102.3+0200').asDateTime

    def testToDateTime6(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 300000, tzinfo=UTC2) == useful.GeneralizedTime('20170711000102.3+02').asDateTime

    def testToDateTime7(self):
        assert datetime.datetime(2017, 7, 11, 0, 1) == useful.GeneralizedTime('201707110001').asDateTime

    def testToDateTime8(self):
        assert datetime.datetime(2017, 7, 11, 0) == useful.GeneralizedTime('2017071100').asDateTime

    def testToDateTimeTwoDigitFraction(self):
        """Two-digit fraction .18 means 0.18 seconds = 180000 microseconds (issue #81)."""
        assert datetime.datetime(2016, 8, 6, 11, 59, 52, 180000, tzinfo=UTC) == useful.GeneralizedTime('20160806115952.18Z').asDateTime

    def testToDateTimeThreeDigitFraction(self):
        """Three-digit fraction .123 means 0.123 seconds = 123000 microseconds."""
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 123000, tzinfo=UTC) == useful.GeneralizedTime('20170711000102.123Z').asDateTime

    def testToDateTimeSixDigitFraction(self):
        """Six-digit fraction .123456 means 123456 microseconds."""
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 123456, tzinfo=UTC) == useful.GeneralizedTime('20170711000102.123456Z').asDateTime

    def testToDateTimeSevenDigitFractionTruncated(self):
        """Seven-digit fraction .1234567 is truncated to 123456 microseconds."""
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, 123456, tzinfo=UTC) == useful.GeneralizedTime('20170711000102.1234567Z').asDateTime

    def testFromDateTimeNegativeOffset(self):
        tz = datetime.timezone(datetime.timedelta(hours=-5))
        assert useful.GeneralizedTime.fromDateTime(
            datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=tz)
        ) == '20170711000102-0500'

    def testFromDateTimeOffsetWithMinutes(self):
        tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
        assert useful.GeneralizedTime.fromDateTime(
            datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=tz)
        ) == '20170711000102+0530'

    def testFromDateTimeNegativeOffsetWithMinutesRoundTrip(self):
        tz = datetime.timezone(datetime.timedelta(hours=-5, minutes=-30))
        original = datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=tz)
        encoded = useful.GeneralizedTime.fromDateTime(original)
        assert str(encoded) == '20170711000102-0530'
        assert original == encoded.asDateTime

    def testFromDateTimeRoundTrip(self):
        """fromDateTime and asDateTime should round-trip correctly."""
        original = datetime.datetime(2017, 7, 11, 0, 1, 2, 180000, tzinfo=UTC)
        encoded = useful.GeneralizedTime.fromDateTime(original)
        assert original == encoded.asDateTime

    def testCopy(self):
        dt = useful.GeneralizedTime("20170916234254+0130").asDateTime
        assert dt == deepcopy(dt)


class GeneralizedTimePicklingTestCase(unittest.TestCase):

    def testSchemaPickling(self):
        old_asn1 = useful.GeneralizedTime()
        serialised = pickle.dumps(old_asn1)
        assert serialised
        new_asn1 = pickle.loads(serialised)
        assert type(new_asn1) == useful.GeneralizedTime
        assert old_asn1.isSameTypeWith(new_asn1)

    def testValuePickling(self):
        old_asn1 = useful.GeneralizedTime("20170916234254+0130")
        serialised = pickle.dumps(old_asn1)
        assert serialised
        new_asn1 = pickle.loads(serialised)
        assert new_asn1 == old_asn1


class UTCTimeTestCase(BaseTestCase):

    def testFromDateTime(self):
        assert useful.UTCTime.fromDateTime(datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=UTC)) == '170711000102Z'

    def testFromDateTimeNegativeOffset(self):
        tz = datetime.timezone(datetime.timedelta(hours=-5))
        assert useful.UTCTime.fromDateTime(
            datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=tz)
        ) == '170711000102-0500'

    def testToDateTime0(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2) == useful.UTCTime('170711000102').asDateTime

    def testToDateTime1(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=UTC) == useful.UTCTime('170711000102Z').asDateTime

    def testToDateTime2(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=UTC) == useful.UTCTime('170711000102+0000').asDateTime

    def testToDateTime3(self):
        assert datetime.datetime(2017, 7, 11, 0, 1, 2, tzinfo=UTC2) == useful.UTCTime('170711000102+0200').asDateTime

    def testToDateTime4(self):
        assert datetime.datetime(2017, 7, 11, 0, 1) == useful.UTCTime('1707110001').asDateTime


class UTCTimePicklingTestCase(unittest.TestCase):

    def testSchemaPickling(self):
        old_asn1 = useful.UTCTime()
        serialised = pickle.dumps(old_asn1)
        assert serialised
        new_asn1 = pickle.loads(serialised)
        assert type(new_asn1) == useful.UTCTime
        assert old_asn1.isSameTypeWith(new_asn1)

    def testValuePickling(self):
        old_asn1 = useful.UTCTime("170711000102")
        serialised = pickle.dumps(old_asn1)
        assert serialised
        new_asn1 = pickle.loads(serialised)
        assert new_asn1 == old_asn1


suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])

if __name__ == '__main__':
    unittest.TextTestRunner(verbosity=2).run(suite)
