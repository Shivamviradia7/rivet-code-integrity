// Static import evidence only. Do not execute or install this vulnerable fixture.
import lodash from 'lodash';
export function sampleNames(users) {
  return lodash.map(users, 'name');
}
