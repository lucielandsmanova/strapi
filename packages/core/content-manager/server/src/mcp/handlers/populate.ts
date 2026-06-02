import type { UID } from '@strapi/types';

import { getService } from '../../utils';
import { getPopulateForLocalizations } from '../../services/utils/populate';

export const buildMcpPopulate = async (uid: UID.ContentType, query: Record<string, unknown>) => {
  return getService('populate-builder')(uid)
    .populateFromQuery(query)
    .populateDeep(1)
    .withPopulateOverride(getPopulateForLocalizations(uid))
    .build();
};
